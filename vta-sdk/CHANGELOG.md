# Changelog

Notable changes to the published crates. Generated from conventional commits by
[git-cliff](https://git-cliff.org) when a release is cut — do not edit by hand.
## [0.124.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.123.0...vta-sdk-v0.124.0) — 2026-12-31


### Added

- **keys**: Warn when an SSHSIG signature rests on the general sign right alone ([#3622](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3622))
- **vta-service**: Let a service create a context DID that signs with ML-DSA-87 ([#3605](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3605))

A service holding `context-did-create` (VTI-CTX-043) could give its context
  an Ed25519 did:webvh only: every template was refused, and a template is how
  the VTA is asked for another key algorithm.

  - New built-in template `context-signer-ml-dsa-87`: one ML-DSA-87 key under
    `authentication` and `assertionMethod`. The Ed25519 update key stays in the
    log only.
  - Such a service may name this template only, without variables. A stored
    template of the same name is refused, and the template checked is the one
    rendered. The VTA still derives every key.
  - The `vta/webvh/dids/create/1.2` reply no longer carries `additionalKeyIds`,
    which its schema forbids.

- **vta-sdk**: Sign detached Trust Tasks with an ML-DSA-87 key ([#3569](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3569))

* feat(vta-sdk): sign detached Trust Tasks with an ML-DSA-87 key

  `DetachedTrustTasks` signed only as a `ClientIdentity`, which holds ML-DSA-65
  at most. `DetachedTrustTasks::from_holder_key` takes any `HolderKey`, such as
  the ML-DSA-87 key of a level-5 `did:peer` (`did_peer::pq_client_holder_key`).
  Additive: existing constructors sign as before.


### Chore

- **deps**: Move to affinidi-messaging-sdk 0.62, affinidi-tdk 0.64 and trust-tasks-rs 0.49 ([#3624](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3624))


### Fixed

- **cli**: Mark every line break that a value brings, on a terminal alone

The print macros count the line breaks of their format string. If a finished
  line has more, a value brought one: each further line begins with a bar. Text of
  several lines of our own is built with `own_text!`.

  - What goes to a file or a pipe is the text as it is. Each of stdout and stderr
    is looked at by itself. A log is cleaned wherever it goes, and has no colours.
  - A signing request, a policy module, an event log and a DID log are written
    without the mark on a terminal as well, since a person copies them. So are the
    commands of `vta room-floors`.
  - The services report the error that ends them to their log. The exit code stays
    1.
  - The SDK refuses a bundled DID log if any entry names witnesses, in whatever
    form.
  - A test over the sources lists each place that goes around the macros, with its
    reason.

  BREAKING CHANGE: `vta_cli_common::commands::acl::format_entry_attestation_grants`
  is gone.
- **cli**: Say first what `bootstrap open` verified

`pnm bootstrap open` and `vta bootstrap open` share one check and say its result
  before the contents of the bundle.

  - With a pinned VTA DID, the bundle's producer has to be that VTA, and its
    signature has to verify under the sealed-transfer key of the VTA's DID
    document. A bundle that is refused, also with `--out`, is not shown.
  - `verify_template_bootstrap` of `vta-sdk` works the VTA's DID document out from
    its DID: it replays the did:webvh log that the bundle carries, and derives the
    document of a did:key. It refuses a DID method whose document cannot be
    checked offline.
  - Where the producer cannot be checked offline, as for a did:key VTA or a DID
    with witnesses, the commands say so, and only the checked digest vouches for
    the bundle. Without the digest there is a warning first and nothing is called
    verified.
  - `cnm bootstrap open` says first when a bundle's credential or digest was not
    checked, and names a digest to install with only if it was checked.

  The documentation says what an offline check covers.
- **cli**: Print text from others as plain text

pnm, cnm, vta and vtc print through one filter. The crate roots define
  `println!` and its kin, and clippy refuses the standard ones, so a new command
  uses the filter without asking for it.

  - The screens on which somebody approves or confirms, those of the offline
    commands too, also clean each value (`shown`, `shown_json`) and are printed
    with `tell!`, which marks the rows a long line goes on in. A row is measured
    so that it fits terminals that draw a ligature or an emoji with a modifier as
    separate characters.
  - `vta_sdk::untrusted_text` holds the one list of characters, with the line and
    paragraph separators and the characters that show nothing or look blank.
    Running text keeps the two joiners and the emoji selector.
  - JSON on stdout stays valid JSON, one-line events and starter files included.
    A DID log or a calendar file is written to a file or a pipe as it is.
  - `shown` cuts a value after 8192 characters and says how many more there are.
    Names in the questions of the prompt library have at most 60.
- Reprovision a DID with more than one version, and two fixes of the client ([#3621](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3621))


### Security

- **vtc-client**: Require the operational key on replies and choose the signing key by authentication ([#3493](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3493))

* security(vtc-client): verify the proof on every HTTPS reply

  HTTPS replies were not verified before this change. VtcClient posted a
  signed Trust Task document to {base}/trust-tasks and believed whatever
  came back: a body that carried no proof, a proof by another DID, or an
  answer to a different request was parsed and used. Anyone who could
  answer on the wire (a TLS-terminating proxy, a hostile or misdirected
  endpoint, a replayed reply) could therefore forge a community's answer,
  including the refusals the client takes as "not found" or "not
  supported". The session transports (DIDComm, TSP) were not affected:
  VtaClient already verifies the reply proof there.

  Every document posted over HTTPS now has its reply checked before it is
  read (VTI-KEY-022, VTI-KEY-106):

  - a proof must be present (absent, null or an empty set is refused);
  - every member's cryptosuite must be eddsa-jcs-2022 or mldsa44-jcs-2024,
    and its proofPurpose authentication, and its verification method must
    belong to the community DID the client was built with. These are
    checked before any DID is resolved, so a server cannot make the client
    resolve a DID of its choosing;
  - the reply's threadId must be the id of the document that was sent, so
    a genuine answer to another request is not accepted as this one;
  - the proof, or every member of a proof set, must verify against the key
    the verification method resolves to, through
    vta_sdk::trust_task_proof::verify_trust_task_proof_value (no new
    cryptography; the SDK's rules for proof sets, key purpose and
    post-quantum posture apply), and the proven signer must be the
    community's DID.

  Eddsa-jcs-2022 alone and the hybrid set (eddsa-jcs-2022 with
  mldsa44-jcs-2024, all members verifying) are accepted. Anything else
  fails closed with the new VtcError::UnverifiedReply { vtc_did, status,
  reason }, where reason is a ReplyRefusal (Unsigned, Malformed,
  UnsupportedSuite, WrongPurpose, WrongSigner, BadProof, KeyUnavailable,
  NotThisRequest, NotADocument). A failing status is held to the same rule
  when its body is a Trust Task document, so a forged refusal cannot steer
  a fallback; a failing status with a body that is not a document (a proxy
  502 or 429) stays a plain VtcError::Http.

  The check is in every HTTPS call site: post_document, the git-ns
  posts (which had a one-off signer comparison on one path only, now
  replaced by this), community elections, the wallet sign-in
  out-of-band posts and the room posts. VtcClient::with_reply_resolver
  supplies another DID resolver; the default is the SDK's shared one.

  Not covered here: the role the signing key holds (VTI-KEY-087 and
  VTI-KEY-088), which the SDK exposes only for approvals, is left to a
  later change; and replies that are not Trust Task documents (the
  sign-in config read) and the challenge-response in connect().

  Behaviour change for callers: a community that answers HTTPS without a
  proof is now refused. room-host's mirror pull needs the primary's DID
  (primary_did) and a primary that signs its answers; a mirror told of no
  primary DID now refuses the pull with a message naming the setting
  rather than checking against a placeholder.


## [0.123.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.122.0...vta-sdk-v0.123.0) — 2026-12-30


### Added

- **vta-service**: Do not retire slots newer than the restored backup ([#3600](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3600))

* feat(vta-service): keep a record of who holds and who owns each DID's keys

  A key change can only wait for a service if the VTA knows which service holds the keys. The VTA recorded that a DID's keys had left it, not to whom.

  - Record the credential each release went to, beside the ACL's own rows, which now also keep when keys were first released and what the holder last proved.
  - Record which party changes a DID's keys. While that is another VTA or a service, every change here is refused with vta/dids:notOwner.
  - Add 'vta holders list', 'clear' and 'set-owner', offline and audited, to look at the record and correct it.

  A build from before this one ignores a recorded owner. did:webs identities are not covered yet.

- **vta-service**: Rotate a key a service holds without a restart ([#3588](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3588))

* feat(vta-service): keep a record of who holds and who owns each DID's keys

  A key change can only wait for a service if the VTA knows which service holds the keys. The VTA recorded that a DID's keys had left it, not to whom.

  - Record the credential each release went to, beside the ACL's own rows, which now also keep when keys were first released and what the holder last proved.
  - Record which party changes a DID's keys. While that is another VTA or a service, every change here is refused with vta/dids:notOwner.
  - Add 'vta holders list', 'clear' and 'set-owner', offline and audited, to look at the record and correct it.

  A build from before this one ignores a recorded owner. did:webs identities are not covered yet.



### Fixed

- Hold DID and key changes, passkeys and rooms to the rights of the entry ([#3606](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3606))

* fix(vta-sdk): refuse a key its DID document marks as revoked or expired

  A key that a DID document marks as `revoked`, or gives an `expires` that has
  passed, verifies no proof (VTI-KEY-127), whatever `created` the proof states
  (VTI-KEY-135). `authorised_method` refuses it although the document lists it
  under the proof's purpose. This is a security fix.

  Any `revoked` counts, one still to come or not a time included, and so does
  an `expires` that is not a time. Such a key does not count among
  the algorithms an identity publishes either (VTI-KEY-222).

- **vta-service**: The sign-in page can enrol a passkey and sign in with it ([#3594](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3594))

`/auth/portal` cut the public key short when enrolling. At sign-in it sent no
  verification method, signed the bytes the challenge's hex digits stand for
  instead of its characters, and read a reply shape the VTA no longer sends. It
  now names the method the enrolment made for the credential, and asks for the
  user verification the VTA requires.

  The demo had copies of the same code, and ran the ceremony on its own origin,
  which the VTA refuses. It opens the VTA's page in a popup instead.

  A test runs the page's script and checks what it sends.



## [0.122.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.121.0...vta-sdk-v0.122.0) — 2026-12-29


### Added

- **vta-service**: Tell holders of a key change and take their answers ([#3586](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3586))

* feat(vta-service): keep a record of who holds and who owns each DID's keys

  A key change can only wait for a service if the VTA knows which service holds the keys. The VTA recorded that a DID's keys had left it, not to whom.

  - Record the credential each release went to, beside the ACL's own rows, which now also keep when keys were first released and what the holder last proved.
  - Record which party changes a DID's keys. While that is another VTA or a service, every change here is refused with vta/dids:notOwner.
  - Add 'vta holders list', 'clear' and 'set-owner', offline and audited, to look at the record and correct it.

  A build from before this one ignores a recorded owner. did:webs identities are not covered yet.

- **vta-service**: Keep a record of who holds and who owns each DID's keys ([#3575](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3575))

* feat(vta-service): keep a record of who holds and who owns each DID's keys

  A key change can only wait for a service if the VTA knows which service holds the keys. The VTA recorded that a DID's keys had left it, not to whom.

  - Record the credential each release went to, beside the ACL's own rows, which now also keep when keys were first released and what the holder last proved.
  - Record which party changes a DID's keys. While that is another VTA or a service, every change here is refused with vta/dids:notOwner.
  - Add 'vta holders list', 'clear' and 'set-owner', offline and audited, to look at the record and correct it.

  A build from before this one ignores a recorded owner. did:webs identities are not covered yet.



### Fixed

- **vta-service**: A deferred presentation presents what its approval listed

- An approval presents the credentials and claims the operator's list named, or
    nothing. It counts once, and runs to its end whatever happens to the caller's
    connection.
  - The approval id is made by the VTA. Read it from
    `credential-exchange/pending/list`.
  - The number and the size of waiting requests are limited, and one answer of the
    list can be shortened. It then says how many more wait.

  Requests that wait from before the update are listed but can only be denied. The
  verifier asks again.

- **auth**: A session answers only to its own token and subject

- An access token is accepted only for the subject of its session, and only
    while it is the token that session issued.
  - A login, and a refresh, store the session together with its token.
  - The assurance level is read from the session. A step-up counts only while its
    window is open.
  - A signed sign-in document must name its signer as the issuer.
  - A signed Trust Task is verified as its issuer's by default. The check that
    returns only the signer has a name that says so; the old name is deprecated.

- **vta**: Act for another DID only with authority over its entry

A caller signs a document that acts at this VTA as another DID, releases that
  DID's keys, changes its document or deletes it only if the caller could itself
  write that DID's access-control entry. The rule covers every task and every way
  in, and is audited.

  - A DID log is imported only once it verifies, and only for a DID this VTA does
    not keep yet. Stored logs are checked at every start.
  - A DID's log is signed only with keys of the context its record is in.
  - A new key record is stored only where none is, under a name of its own DID.
  - The stored secret of an imported or internal key is used only for that key.
    Such a key keeps its name.
  - A backup, a restore and what reaches the whole VTA need an administrator whose
    entry is not narrowed.
  - `keys/derive-and-sign` signs its payload framed, as `keys/sign` does. A program
    that checks such a signature must frame the payload too.

  For operators: with the VTA stopped, run `vta keys check` and
  `vta did-mgmt dids check-logs` after the update. docs/02-vta/did-webvh-update.md
  says what to do with each finding.

- **vta**: Refuse witnesses until their proofs can be collected ([#3571](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3571))

* fix(vta): refuse witnesses until their proofs can be collected

  Setting `witnesses` in an update of an ordinary DID succeeded, and every
  entry after it then failed with "Couldn't find secret for witness": the
  VTA does not collect witness proofs yet, and the entry that removes the
  witnesses needs them too. The DID could not be updated, rotated or
  deactivated again.

  - An update naming witnesses is refused before anything is written, with
    the framework's malformedRequest: the task declares no code for it. An
    update that leaves them alone is unaffected.
  - A DID whose log already names witnesses is refused every new entry with
    a message that says why, before any key is minted or signed with. The
    same check covers rotation, deactivation and the key-role append.
  - A WITNESSES value a template's document does not use is refused. The
    room, vtc-group and vtc-event built-ins declared the variable and
    dropped it.
  - The room anchor's refusal no longer advises configuring witnesses.



## [0.121.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.120.0...vta-sdk-v0.121.0) — 2026-12-27


### Added

- **vta-sdk**: Reach the VTA over TSP first in the integration module ([#3566](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3566))
- **vta-service**: Voters and trustees take part in voting/election/register/0.5 elections ([#3554](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3554))


## [0.120.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.119.0...vta-sdk-v0.120.0) — 2026-12-27


### Added

- **vta-sdk**: Add the mlkem1024p384 key type ([#3495](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3495))

* feat(vta-sdk): add the mlkem1024p384 key type

  Adds KeyType::MlKem1024P384, the JOSE HPKE-10-KE (MLKEM1024-P384)
  post-quantum hybrid key-agreement key of keys/_shared/0.6.

  - No multicodec exists for it: both prefixes are empty and the key is never
    chosen by prefix (`from_public_multibase` skips empty-prefix types). Both
    halves are `u` + unpadded base64url: the public key (1,665 bytes) and the
    32-byte seed.
  - Listed from keys/_shared/0.6; the older `listed_before_*` helpers exclude it.
  - Bundle loaders skip the key with a warning, as for any type without a
    loader, so the other keys in a bundle still load; loading it directly, or
    as a verifier key, is refused. No derivation, custody or DID publication
    yet.

- **vta-sdk**: Mint a level-5 client did:peer (ML-DSA-87, optional TSP key) ([#3478](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3478))

`mint_pq_client_peer` mints Ed25519 + ML-DSA-65 + X25519 + ML-KEM-1024 +
  an MLKEM768-X25519 TSP key. A client that needs NIST level 5 (CNSA 2.0)
  had no way to sign with ML-DSA-87 or to drop the level-3 TSP key.

  - `PqSignatureLevel` (non_exhaustive) and `mint_pq_client_peer_with(
    mediator, level, with_tsp_key)`. `mint_pq_client_peer` delegates with
    (ML-DSA-65, TSP key): its output is unchanged.
  - `HolderKey::with_ml_dsa_87` signs the proof set [eddsa-jcs-2022,
    mldsa87-jcs-2024]; `pq_client_holder_key` picks the ML-DSA-87 entry when
    the bundle has one. The `pq` posture check already accepts any ML-DSA proof.
  - A DIDComm-only ML-DSA-87 identity is about 5,900 characters (7,600 with
    the TSP key), inside the 8,192 limit and the mediator's 4,096 counted bytes.
  - `ClientIdentity::from_bundle`, the `connect_*_bundle` constructors and
    `SessionStore` stay ML-DSA-65 only. An ML-DSA-87 bundle is refused
    (`from_bundle` yields none, the constructors return a validation error)
    so it never becomes an Ed25519-only identity.
  - docs: cold-start says `upgrade-pq` goes through the VTA's mediator
    ([#3471](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3471)), still mints ML-DSA-65, and names the new function.

  `pnm auth upgrade-pq` is unchanged (ML-DSA-65). Tests: `-p vta-sdk -p
  pnm-cli --lib` did_peer, trust_task_sign, resolver, client; clippy, fmt,
  check-docs; `cargo check -p vta-service`. Not run: a live mediator or
  DIDComm session, the e2e pq_session_upgrade test.

- **vta-service**: VTI-KEY-152 — receivers accept anoncrypt(sign); opt-in post-quantum signed DIDComm replies ([#3527](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3527))

VTI-KEY-152, as amended by trustoverip/dtgwg-vti-spec#227. **Stacked on #3516** (messaging SDK 0.60, mediator 0.72.0): review and merge that first, then this one retargets to `main`.

  ## Why
  No post-quantum KEM authenticates a sender (RFC 9180 §5, draft-ietf-hpke-pq §7.2). Authcrypt authenticates its sender with its classical ECDH-1PU step, even inside the hybrid `ECDH-1PU+MLKEM1024` envelope. Where a sender's authentication has to resist a quantum adversary, the spec has it sign with a post-quantum key first and then encrypt anonymously: `anoncrypt(sign(plaintext))`.

  ## Receiving (on)
  - `vta_sdk::didcomm_policy::unpack_policy()` is the SDK default plus `AnoncryptSignPlaintext`.
  - The VTA's main messaging session, every `SessionHub::new` session and `vti_common::host_session` now unpack under it.
  - Messaging SDK 0.60.2 (affinidi/affinidi-tdk-rs#1285) reports such a message as from its `from` only when both hold:
    - a verified signature is by a key `from` lists under `authentication`;
    - the receiver is named in `to`.

    Otherwise the message has no authenticated sender, and the inbound gate refuses it as it refuses anoncrypt.
  - `bind_authcrypt_sender` (REST `/auth`, vault unseal) still accepts authcrypt only.

  ## Sending (off by default)
  - `vti_common::didcomm_pack::pack_anoncrypt_signed` signs with a named `authentication` key, then anoncrypts.
  - The authcrypt-only census now also fails on a signer named anywhere outside that module.
  - `[crypto] pq_signed_didcomm` (default `false`) packs the VTA's DIDComm replies this way, both live and held, using its own ML-DSA-65 `authentication` key (`self_keys::pq_authentication_key`).
    - Under it, a reply the VTA cannot sign with that key is not sent. It is never authcrypted instead.
    - Boot warns, with `security_alert`, when the own DID lists no such key.
  - It stays off by default for two reasons:
    - the signature is transferable proof that the VTA sent the reply;
    - the browser wallet's DIDComm library cannot unpack this wrapping yet.

  ## Not in this PR
  - Other senders (VTC, collector, push engine, room host) still send authcrypt.
  - The VTC's own receiving session is not widened. Neither are the collector, watch-address and transient-handshake sessions.
  - The browser wallet / JS DIDComm library cannot unpack `anoncrypt(sign)` yet.

  ## Tests
  - `didcomm_policy` unit test.
  - `didcomm_pack`: a packed message is anoncrypt over a JWS; the default policy refuses it; the VTI policy unpacks it with the signer as `from`; a signer other than `from` is refused.
  - `[crypto] pq_signed_didcomm` defaults off and round-trips.
  - The own identity's posture test asserts `pq_authentication_key` finds no key under classical and the ML-DSA-65 key once hybrid.
  - Census.
  - Locally: 101 targeted tests pass; clippy `-D warnings` is clean on vta-sdk, vti-common and vta-service; the workspace check and `check-docs.py` are clean.

- **vta-service**: Context-did-create lets a service set a minted DID on a context with none (VTI-CTX-043) ([#3536](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3536))

A service owner, or a sub-service it delegated to, holding the new additive
  capability context-did-create may make the did:webvh (or did:scid) identity a
  create mints its context's primary DID, on a context in its reach that has no
  primary DID, without an administrator. Only when the VTA derives every key from
  the context's own base and builds the document itself: a create naming a key,
  document, log or template is refused. A sub-service holds it only while every
  writer up to the service root does (service::chain_holds). The set is a
  compare-and-set on the context record and audited context.primary_did_set
  before the write; refusals are audited context.did_create_denied with a
  security alert. Changing or clearing that DID stays administrative.

  Entry-bound, delegable in a service, listed additive in vti-common and vta-sdk;
  pnm's service-owner notice says what it adds.

- Receipts only to senders with standing, on messaging-sdk 0.60, affinidi-tdk 0.62 and delivery 0.4 (VTI-TRN-061) ([#3516](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3516))

Prerequisite for VTI-KEY-152 (signed-anoncrypt senders), split out by decision: this PR moves the stack and installs the receipt policy; KEY-152 builds on it.

  ## What

  `affinidi-messaging-delivery` 0.4 sends **no** delivery receipt until the node installs a `ReceiptPolicy` (VTI-TRN-061: a receipt goes only to a transport-authenticated sender holding an ACL entry or a relationship of the kind VTI-NTF-030 / NTF-034 counts, charged to its VTI-TRN-029 bound; allow-all is forbidden). Every messaging service now installs one.

  | Service | Policy | Standing |
  |---|---|---|
  | VTA main session, collector persona sessions, watch addresses | `messaging::receipt_policy::VtaReceiptPolicy` | live ACL entry by the sign-in rule (disabled/wiped device: none); membership or relationship credential in force, any context; `[notifications] accept_from`. **Not** `accept_any`. |
  | VTC | `notifications::inbox::VtcReceiptPolicy` | the NTF-034 policy: live ACL entry, acknowledged network membership, relationship in force with the community DID |
  | vta-sdk `DIDCommSession` | `PeerReceiptPolicy` | the peer node the session is for, compared as an identity |
  | VTA transient handshake | none | its only peer is the VTA itself |

  Budget (VTI-TRN-029): a sender with a live ACL entry, or (VTA) one named in `accept_from`, is answered without any lookup charge. The credential or relationship lookup for any other sender is charged to the bound of senders without standing *before* the lookup. A standing found that way is remembered for 60 s (`vti_common::standing_cache`, positive answers only, 4,096 parties at most), so a community pushing to a member's VTA is not charged to that shared bound on every receipt and strangers asking for receipts cannot starve it. The receipt itself is charged to the sender's own share. A refused charge declines the receipt.

- **vta-service**: Services — service-owner, reach, sub-service delegations, context-messaging-release (VTI-CTX-039 – 042, 044, 045) ([#3509](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3509))

* feat(vta-service): context-messaging-release releases a context DID's messaging keys alone (VTI-CTX-044)

  Adds the additive capability `context-messaging-release` (spec #227,
  VTI-CTX-044): through `vta/contexts/secrets` 2.0, the private keys the
  key-role record gives the `messaging` role and whose only relationship is
  `keyAgreement` — never a key that signs, never the update authority.

  - Bound exactly as `context-secrets-release` (VTI-CTX-031 via VTI-CTX-044):
    `RELEASE_CAPABILITIES` drives the one-context scope check, the change
    authority, the hand-off exclusion, the holder-of-record lifecycle and the
    backup restore check for both.
  - Every other key is left out before any refusal reads it, so a DID with no
    messaging key (a level-1 identity) is answered with an empty `secrets`
    array, never `failedPrecondition` (VTI-CTX-044 item 2).
  - Precedence `key-export`, then `context-secrets-release`, then this
    (VTI-CTX-044 item 4); audit rows name the authority relied on.
  - Reuses the release path, the decryption hold and the holder rows.

  Service-owner reach (VTI-CTX-040) follows once writer departure
  (VTI-ACL-074 - 079) lands.

- **vta-sdk**: The client of vta/contexts/secrets/2.0, a context DID's keys sealed v3 to a fresh key ([#3508](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3508))

#3476 added the VTA's `vta/contexts/secrets/2.0` handler; the SDK had no client for it (`fetch_context_secrets` and the detached pair were 1.0 only). This adds one, following the client side of `external/credentials/issue/0.5`, which already seals v3 to a `sealingKey` its request names.

  ## What it adds (vta-sdk, `client` + `sealed-transfer`)

  - **`VtaClient::fetch_context_secrets_sealed(context_id, expected_did)`**:
    - makes a fresh ML-KEM-1024 key pair for each call (`ContextSecretsSealingKey`; the decapsulation key is zeroized on drop and never appears in `Debug`);
    - builds the 2.0 payload through the generated type;
    - signs it and sends it over the client's own transport (TSP > DIDComm > HTTPS), not through `dispatch_trust_task`: the reply is bound to the request it answers before anything in it is read (below);
    - opens the answer, destroying the decapsulation key with it.

    A transport's resend sends the same document, so the same key. `retry_safety` already classifies 2.0 `RetrySafe`.
  - **`DetachedTrustTasks::context_secrets_sealed_request` / `open_context_secrets_sealed_reply`**: the request (`DetachedContextSecretsRequest`, not `Clone`) holds the sealing key in memory. `open_context_secrets_sealed_reply` takes it `&mut`: a reply shown to be the VTA's answer (a release or a verified refusal) ends the request and destroys the key (producer item 1), so a second answer to the same document is refused; a reply that is not shown to be the answer leaves the key, so the genuine one still opens. `is_answered()` tells which.
  - **`ContextSecretsRelease::check_against(&did_document)`** (producer item 6): the document's `id` is the DID; every `active` key's `keyId` names a verification method of it (under `verificationMethod` or embedded in a relationship, absolute or relative id); and for every key the document names, the public key derived from the released private key is the method's (`publicKeyMultibase`, either encoding, or a `publicKeyJwk` whose `kty` and `crv`/`alg` name the key's own algorithm: `OKP` Ed25519 / X25519, `EC` P-256, `AKP` ML-DSA-44/65/87 with `pub`; ML-KEM keys are compared by `publicKeyMultibase` only, and a JWK for one is a refusal; `mlkem768x25519` from its base64url seed, chosen by `keyType`). One derivation per key type: an `x25519` key is its scalar, never an Ed25519 seed read as one. Fails closed on a method it cannot compare. Every caveat (method docs, types, README, integration guide, detached opener) now points at it.
  - **`open_context_secrets_response`**: the one opener, holding the spec's producer rules. Any failure discards the whole bundle and returns no key. A bundle opens only if:
    - `sealedSecrets` is exactly one v3 bundle to the request's key (`open_bundle_v3`; v2 and v1 are refused unopened);
    - the cleartext is `SealedPayloadV1::ContextSecrets`;
    - its `did` and `bundleVersion` equal the signed response's;
    - the DID is `expected_did`, when the caller gives one;
    - `bundleDigest` equals the SHA-256 of the RFC 8785 form of the opened `secrets` (`serde_json_canonicalizer` into a zeroizing buffer, as the handler computes it);
    - every `keyId` is a DID URL under the DID;
    - `holdUntil` is present on exactly the `retiring` keys. The schema cannot state this rule; the spec's Definitions do.

    The opener uses `PinnedOnlyPolicy::CallerHasIndependentTrustAnchor`: the anchor is the verified `#response` proof (Conformance item 10).
  - **`ContextSecretsRelease`** (`#[non_exhaustive]`):
    - holds the zeroizing `ContextSecretsSealed`, the recomputed digest, `bundle_version()` and `did()`;
    - `keys()` yields each `ReleasedKey` (with a hand-written `Debug` that never shows the private key) and its `ReleasedKeyState`: `Staged`, `Active` or `Retiring { hold_until: SystemTime }`, with `may_sign()` and `keep_at(now)`. A state this build does not know refuses the bundle rather than installing a key it cannot honour;
    - an empty `secrets` array is `is_empty()`, an answer and never an error.

  ## Consumer API additions (from the webvh 2.0 client)

  - `ReleasedKey::private_key_zeroizing() -> Zeroizing<String>`: an owned copy of the private key that is zeroized on drop. `private_key_multibase()` stays.
  - `ReleasedKey::sdk_key_type() -> Option<vta_sdk::keys::KeyType>`: a test holds every schema key type to the SDK enum.
  - `VtaClient::fetch_context_secrets_sealed_within(context_id, expected_did, timeout)`. The default stays 30 s.
  - `ContextSecretsRelease::from_cleartext_for_tests` (feature `test-support`): a release built from a cleartext the caller makes, held to the cleartext rules (DID URLs, each named once, `holdUntil` on exactly the `retiring` keys).
  - `ContextSecretsRelease::shows_holder_of_record()` and `shows_withdrawn(key_id, held_as)`: 2.0 producer item 7 as tf#1686 states it. A newer release that carries a `staged` or `retiring` key was made to the holder of record, and every key it leaves out is withdrawn (a `retiring` key before its `holdUntil` included). Any other release shows only which keys are `active`: a held `active` key it leaves out is withdrawn, a held `staged` or `retiring` one is not. The docs say the same, and that `bundleVersion` counts the DID's whole key set, so it can rise while a caller's keys and `bundleDigest` stay the same.

  ## Typed refusals

- **acl**: A removal that is not a revocation suspends under removed, never revoked (VTI-ACL-078) ([#3529](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3529))

* build(vti-specs-core): pin acl/show 0.6, acl/list 0.7, acl/revoke 0.5 and acl/suspended/list 0.2

  The AclEntry 0.6 versions (trustoverip/dtgwg-trust-tasks-tf#1685), fetched
  from the published registry with `trust-tasks update` for these slugs only,
  beside the versions already pinned. AclEntry 0.6 adds the suspension causes
  `removed` and `authorityRemoved` (acl/_shared/0.6 CONVENTIONS §15 item 8).
  The registry marks the older acl/list, acl/revoke, acl/show,
  acl/suspended/list and acl/swap-key bundles superseded; those bundles are
  refreshed in place.

  acl/swap-key/0.4 is not pinned: it extends 0.3, which this VTA does not
  serve (a single-use, audience-bound object or string `linkProof`, the
  `claimLapsed` refusal), and serving it would claim those.



## [0.119.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.118.0...vta-sdk-v0.119.0) — 2026-12-26


### Added

- **acl**: Transfer or suspend what a departing writer wrote (VTI-ACL-074 – 079) ([#3515](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3515))

* build(vti-specs-core): pin acl/revoke 0.4, acl/show 0.5 and acl/suspended/* 0.1

  The When-a-writer-departs tasks (trustoverip/dtgwg-trust-tasks-tf#1663),
  fetched from the published registry with `trust-tasks update` for these
  slugs only. The registry also marks the older acl/list, acl/revoke and
  acl/show bundles superseded; those bundles are refreshed in place.

  acl/list 0.6, acl/grant 0.5, acl/update 0.6 and acl/swap-key 0.3 are not
  pinned: they need AclEntry 0.5 delegations and expectedVersion, which this
  VTA does not yet serve.

- **vtc**: Serve auth/step-up/requests/show 0.2 (VTI-LNK-129) ([#3501](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3501))

* fix(vtc): answer a step-up hand-off only to its subject, without spending it on anyone else (VTI-LNK-126, VTI-LNK-129)

  `auth/step-up/requests/show/0.1` answered a handle to whoever signed the
  reading first, typically a fresh `did:key`, and spent it doing so: anyone who
  saw the `step-up` link could read the operation and deny the person their
  read.

  A handle is now answered only to a reading issued and signed by the step-up's
  subject, with a proof made for `authentication`, and never by a key this
  community records as acting for someone (`acts_for_approver`, VTI-KEY-235).
  Every other reading gets the same `notFound` as an unknown handle and leaves
  the handle live: `take_handoff` looks the row up, compares its subject with
  the verified signer, and only then takes it, so the take stays the one atomic
  spend the subject's own reads race for. A reading refused before the lookup
  is logged as a security event, without the handle.

  Nothing here depends on a new task version: the wire is 0.1's, and a wallet
  that reads as the subject (VTI-LNK-129) is answered as before.

- **vta-service**: Context-secrets-release, the authorization layer for vta/contexts/secrets 2.0 (VTI-CTX-030 – 037) ([#3476](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3476))

Serves `vta/contexts/secrets/2.0` (trustoverip/dtgwg-trust-tasks-tf#1659, pinned here) and adds the additive capability `context-secrets-release` (trustoverip/dtgwg-vti-spec#211, VTI-CTX-030 – 037). With the capability, a provisioner can fetch the keys of one context's DID for the service that runs as that DID, without being an administrator and without `key-export`.

  This replaces the original "creator = owner" design.

  ## What 2.0 does

  - **Sealed keys.** The keys are sealed with sealed transfer v3 (ML-KEM-1024, HKDF-SHA384, AES-256-GCM) to the fresh `sealingKey` the request names, under `PinnedOnly`. They never travel in the clear. The response carries `did`, `bundleVersion`, `bundleDigest` (SHA-256 of the RFC 8785 form of the sealed `secrets`) and `sealedSecrets`.
  - **Recipient order (Conformance items 1 – 7).**
    1. The signer is checked first: a caller whose DID document lists ML-DSA authentication methods must sign with one of them. Then the `sealingKey` (FIPS 203 §7.2 check, single use).
    2. Entitlement and binding.
    3. `notFound`, `failedPrecondition`, `notReleasable`.
    4. The capability's own conditions.
    5. `responseTooLarge`, bounded from the planned keys' types before any key is loaded. If a key can't be measured, that is an internal error, not `responseTooLarge`.
  - **Single-use `sealingKey`.** Its SHA-256 is recorded (`sealing-key:` in `sealed_nonces`) against the first document `id` it arrives with. Any other document presenting the same key gets `sealingKeyInvalid`. The record also lists the bundle ids sealed to the key. The record and the matching `sealed-nonce:` rows are kept until the document can no longer be accepted (its `expiresAt`, or the freshness window, plus the skew), then the storage thread sweeps them.
  - **Duplicates.** A duplicate is dispatched again (`reissued_on_redelivery`). It re-checks entitlement and answers from the DID's current keys, sealed to the same key. No response is kept (`Discloses::Secret`).
  - **`bundleVersion`.**
    - The decision proposes a version, read-only.
    - It is raised only after the size check and the seal succeed.
    - At that point the DID's key state is read again and must match the state the decision read. The raise is a compare-and-set against the row that was read, so an older state can never take a higher version.
    - A release that loses the compare-and-set is discarded as an internal error, and the producer retries.
  - **Cleartext handling.** The cleartext (`ContextSecretsSealed`) zeroizes every private key when dropped. Each key is copied into it exactly once and moved into the seal, never cloned. The canonical form the digest is computed over is held in `Zeroizing`.
  - **Policy gate.** 2.0 goes through the policy gate, so an approval rule on its URI applies on top of the entry's `stepUp`.

  ## Two authorities (VTI-CTX-030 item 3)

  - **An entry `key-export` entitles for the context** gets a VTI-VTA-003 export over 2.0. This holds whether or not the entry also holds the capability.
    - Its scope must cover the context, and the task's own refusals apply in order.
    - Each key passes the export door, which checks `key-export` again. Each key's audit row and the summary row name `authority=key-export`.
    - The DID is recorded as exported, as 1.0 records it. No holder of record is recorded by the entry.
    - It gets the DID's `active` keys only.
    - It is not refused over HTTPS: the seal protects the keys (2.0 *Security*).
  - **An entry holding only `context-secrets-release`** is decided under the capability.

  ## The capability

  ### Granting and keeping it (VTI-CTX-031)
  - Granting it needs unrestricted act authority. No role, no `context-create` and no creator record implies it.
  - It is held only by an entry acting in exactly one context. A later change to that entry's act scope, expiry, `stepUp`, key narrowing or role also needs unrestricted authority, unless the change drops the capability.
  - It follows a rotation of the entry. A hand-off never carries it, and a new entry for the same DID does not get it back.

  ### Authorization (VTI-CTX-034 order)
  1. **Entitlement, before the context is looked up.** The check reads the stored entry. It must be live and identified, hold the capability and name exactly the context asked for. The request must be 2.0, and the binding must be end to end (TSP or DIDComm). Then the entry's `stepUp` applies.
  2. **The task's refusals.**
     - `notFound`.
     - `failedPrecondition`: no DID, the DID is deactivated, or every key is withdrawn.
     - `notReleasable`: a never-exportable, internal or non-exportable key, or the log's update authority.
  3. **The capability's conditions (VTI-CTX-033).** Each one is answered with the same `permissionDenied`, carrying the text of the caller's own `key-export` refusal.
     - The DID is durable (`did:webvh` or `did:scid`), its log is held by this node, and it is not the node's own DID.
     - Each key backs a method in this node's records, with the published public key.
     - Each key is derived strictly under this context's own base (VTI-CTX-037).
     - Each key is in force and within the entry's key narrowing.
     - No identifier of the DID or of any key is an ACL subject.

  The reason for every refusal goes only to the audit trail (`key.secret_export`, `denied`, `condition=…`) and the log.

  ### Accepted residual risk
  A released level-1 key is one of the head entry's `updateKeys`. It can't extend the log, but it could sign a replacement for the head. This is recorded in vti-spec, which recommends witnesses for a released DID.

  ### Holder of record (VTI-CTX-032, VTI-CTX-035)
  - Before any key is loaded, the entry is recorded as a holder of record by its `entryId`, beside any other holders. Staged keys go only to a holder of record, as `state: staged`.
  - Every write that removes the entry or the capability (update, delete, revocation, expiry, context deletion, hand-off) removes these records in the same batch. It also records the removal, which reaches the audit trail as `acl.context_secrets_release.removed`, and raises an alert recommending rotation.
  - The held-key guard counts these records. `prune_holders` is the backstop.

  ### 1.x
  1.x carries keys in the clear, so it is refused to an entry that holds the capability without `key-export`.

  ## Not done

  - **Decryption hold (VTI-KEY-236, VTI-CTX-033 item 4; trust-tasks-tf #1666, vti-spec #226).** A removed `messaging` key a holder of record holds stays `retiring` until the removing entry's cache horizon. The activation that retires its record records `role_hold:<key id>` (its `holdUntil` and the holders' entryIds at publication) in the same batch. Until `holdUntil` it goes to a holder of record named there, as `state: retiring`, for decryption only; never after, never to a later holder, never under `key-export`; a revoked key never. A rotation's `messaging` predecessor past its switch carries its planned hold (`overlapUntil` + horizon) until removal is published. Retiring signing keys and keys under a `retire_pending:` mark stay withheld. Custody admits the hold only under `InForce::DecryptionHoldToHolder`, pinned by `tests/it/decryption_hold_census.rs`. `vta/contexts/secrets/changed/0.2` is pinned but no notice is sent yet (phased change not implemented); `role_keys::decryption_hold` is the value its `retire` notice will state.
  - **Restore.** A restore rolls back `bundleVersion`, the holder-of-record records and the sealing-key records. The module docs say so and recommend rotating the keys of every DID released since the backup was taken.
  - **SHOULD items left out.** The SHOULD warning when a later ACL entry names a released key or DID identifier (VTI-CTX-033) is not implemented. Second-party consent on the grant is left to approval rules.

  ## Tests

  `vta-service/src/trust_tasks/context_secrets_release_tests.rs`, run against real identities:
  - **Every condition above**, through the decision and delivery layers.
  - **The 2.0 handler:**
    - the seal and digest;
    - the `sealingKey` checks and single use;
    - the declared codes;
    - HTTPS refused under the capability;
    - `key-export`-only and both-authority answers;
    - staged keys going to the holder of record only;
    - `responseTooLarge` after entitlement, with nothing loaded and no version raised;
    - the ML-DSA signer refused before the key is decoded;
    - sealing-key and nonce rows swept after acceptance;
    - a key state that changes before the commit raising nothing.
  - **Through the dispatch spine:** a duplicate dispatched again and answered from the current keys, with nothing kept in the accepted-document record; a denying policy rule applied before the handler.

  Results at b04f466cc:
  - **Workspace nextest:** 11214 of 11216 pass. Two tests timed out under full-suite load, `restore_tests::every_backed_up_keyspace_survives_a_round_trip` and `audit_coverage::every_consequential_task_records_an_audit_entry`. Both pass when run alone (63 s and 80 s).
  - **VTC:** 4353 of 4353 pass.
  - **Also clean:** doctests, clippy `-D warnings`, fmt, `check-docs`, and `cargo check -p vta-service --no-default-features --features rest,didcomm`.

  A held `messaging` key is not destroyed when its `holdUntil` passes; the divergence from `vta/dids/keys/retire` 1.5 Conformance item 4 is recorded in Appendix F (trustoverip/dtgwg-vti-spec#229).

- **acl**: Replace the withdrawn hand-off with claimBy bootstrap entries (VTI-ACL-004/053/059, CLT-014/029) ([#3503](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3503))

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

- **vta-cli-common**: Raise a held service DID with a layout and the holder-break acknowledgement ([#3498](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3498))

Lets an operator raise a VTA-provisioned service DID (such as did-hosting's) to key assurance level 2, choosing its key types:

  - `pnm did-mgmt dids upgrade --layout role=alg[,alg] …` sends `vta/dids/upgrade` 1.5's `layout`, checked against the vta-key-roles registry (operational and messaging required, each once). For example: `operational=ed25519,mldsa65 messaging=x25519,mlkem768x25519,mlkem1024 attestation=ed25519,mldsa44`. The SDK's `UpgradeRequest` gains `layout`; it is `#[non_exhaustive]`, so the addition is not breaking. A layout naming `mlkem768x25519` is refused before the fallback to 1.3, which cannot carry it.
  - `--acknowledge-holder-break` on `dids upgrade` and `dids posture` (VTI-KEY-233). A `heldElsewhere` refusal prints the safe sequence and the operator's own command again with the flag added. Where no override exists (VTI-KEY-230/231, a revoke on a held DID), the refusal says so and offers no override.
  - The did-key-change-lifecycle design note records that a VTA-provisioned service DID is owned by the VTA, which holds its update and pre-rotation keys, with the service as holder of the operating keys (VTI-KEY-226/227/114). A self-managed did-hosting daemon owns its DID and stays at level 1 (VTI-KEY-072/113). The acknowledged path runs inside the recorded Appendix F.6 row for VTI-KEY-147/228/229.

- An optional OIDC provider for wallet sign-in (vti-oidc-provider) ([#3449](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3449))

* docs(oidc): propose an optional OIDC provider for wallet sign-in

  A design note and build plan for an optional sidecar that is an auth/oob relying party on one side and an ordinary OpenID Connect provider on the other, so an existing web app can offer wallet sign-in by configuration alone. Admission is an allow list of DIDs, closed by default; apps receive a pairwise subject and never a verified email.

  The plan breaks the work into steps, each its own commit in this branch: shared-crate prerequisites (inbound cookies, the Ed25519 JWS algorithm name), the provider crate, safe identity linking, conformance, operations, back-channel logout and admission from VTC membership.



### Fixed

- **approvals**: Scoped approval rules, approver authority, witness-change caps (VTI-APV-001/006/009, KEY-182, KEY-199) ([#3502](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3502))

* fix(key-assurance)!: cap level 3 on an unauthorized witness change (VTI-KEY-199 items 3, 5)

  VTI-KEY-199 item 3 caps a level-3 version at level 2 where the witness set was
  altered or the witness threshold lowered from the previous version's, unless
  the previous recovery key (t members, for a threshold custodian) authorized it
  or it carries verifiable evidence of the VTI-KEY-181 quorum. Item 5 keeps every
  later version at most level 2, and disregards approvals from witnesses that
  change admitted, until a version the recovery key authorizes restores the set.
  Neither was implemented: a compromised VTA could swap in its own witness and
  stay at level 3.

  - `VersionFacts` gains `witness_set`, `witness_approvals` and
    `quorum_evidence`; `Cap` gains `WitnessChangeUnauthorized` and
    `WitnessChangeUnrestored`.
  - `establish_levels` applies the condition between consecutive versions that
    both declare level 3, carries the cap forward, and judges "witnessed" (item 3
    `NotWitnessed` and the commitment-change condition) without the admitted
    witnesses while it holds. Only the recovery key in force before the change
    restores, so a commitment the admitted witness let through cannot.
  - The did:webvh adapter reports the configured witness set and each governing
    witness whose proof on the entry, or a later one, verifies; it reports no
    quorum evidence, which a did:webvh log does not carry.

  VTI-KEY-201 is unchanged: an artefact still takes the lowest level among the
  versions binding its key, which now reflects the new caps.

- **vta-service**: Keep no copy of a ballot in the records that answer a repeated vote ([#3507](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3507))

vta/pcs/vote and vote-encrypted responses are no longer kept in the
  duplicate-execution record or the idempotency cache, and a vote that fails
  schema validation is no longer quoted in the log (VTI-VOT-100, vta/pcs/vote
  Retention). The vote tasks are RetrySafe: every cast under a ticket has one tag,
  of which the ballot box counts one ballot (VTI-VOT-041), so a client whose
  response was lost asks again in a new document.



### Security

- **acl**: Let an ACL write set stepUp.require: self again (VTI-ACL-002) ([#3506](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3506))

* security(acl): enforce an entry's own step-up requirement again (VTI-ACL-002, VTI-CTX-036)

  An access control entry may carry a step-up requirement (VTI-ACL-002), and
  a node must apply the entry's `stepUp` member (VTI-CTX-036). The VTA did,
  until #914 (1bbd4bb91): the requirement was folded into the
  `[auth.step_up]` floors by `resolve_step_up` (#329, 3c9dbc0e9), and when
  the floors were retired the only code that read `step_up_require` went with
  them. New writes were refused from then on, but an entry that already
  carried the field -- written before #914, or restored from a backup -- kept
  showing it on every read and gated nothing, on any transport.

  The pre-dispatch gate every Trust Task passes through (HTTPS, DIDComm, TSP;
  the consent-delegated execution included) now applies the caller's
  entry's requirement, read from the stored entry, independently of the
  approval rules and of `[policy] enforcement`:

  - `self`: refused with `auth:step_up_required` and the VTA-signed
    `auth/step-up/approve-request` -- the same refusal a `requireStepUp` rule
    gives -- until the session row carries a live step-up elevation. A token's
    `aal2` (a passkey sign-in) is not enough on its own.
  - `delegated`, `delegated-any`: refused outright. Satisfying them would
    elevate the subject's session on another party's approval, which
    VTI-APV-005 forbids. The refusal names the replacement (a consent rule)
    and how to clear the field.
  - A store error reading the entry or session fails closed.

  The passkey-VM REST routes, which never reach the gate, apply the same
  check and refuse with `ApprovalRequired` carrying the same code and
  approve-request. A scheduled request made on an entry's authority (key-role
  auto-retire) is withheld, as it is for a `requireStepUp` rule. Not gated:
  the step-up and consent answers, signing out, `auth/whoami`, public tasks
  and the unconditioned HCP revocation.

  `acl/update/0.3` `stepUp.require: null` now clears the field; it was
  dropped, which left an administrator no remote way to remove a requirement
  this VTA refuses to satisfy. Setting a value on a new write is still
  refused (the message no longer claims a stored value is ignored).



## [0.118.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.117.0...vta-sdk-v0.118.0) — 2026-12-23


### Added

- **hcp-client**: Native HCP client steps 2 to 14 - grant store, connect scan, create entries, open scan, persistent grants ([#3448](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3448))

* feat(vta-sdk): sealed records over the session store's backends

  A RecordStore keeps opaque records on the backends SessionStore uses. Secret-store backends hold them as they are; the plaintext file backend, or a custom backend that does not declare itself a secret store, takes a record only sealed under an operator-supplied key (AES-256-GCM, a fresh nonce per write, the storage key as associated data), and writes nothing without one.

- **vta-service**: Serve vault/sign-trust-task/0.4 with item-7a user verification ([#3467](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3467))

A principal at key assurance level 2 or 3 signs an approval (`auth/oob/grant`
  0.5, `auth/step-up/approve-response` 0.8, `task-consent/decision` 0.3) with its
  operational key, and only on its user verification bound to that exact document
  (VTI-KEY-089, `vault/sign-trust-task/0.4` item 7a). The VTA now serves 0.4.

  - Form 1: a `task-consent/decision` (0.2 or 0.3) from the requesting device,
    addressed to the VTA, fresh, approving, its `challenge` and `payloadDigest`
    the envelope's digest, issued by its signer: the device's enrolled UV key
    (which must not be the device's own key), or the device's key with `webauthn`
    or `pin` evidence. The decision id is spent once, after signing and before the
    signature is released; a lost race withholds it. Grant 0.5 also passes the oob
    gate (login only, enrolled device, entry target, grant id burned).
  - Refusals are `notSignable` with the 0.4 reasons (`assertionMethodVersion`,
    `userVerificationRequired` / `Invalid` / `Declined` / `Locked` /
    `FactorRefused` / `Spent`, `attemptsRemaining`), audited; invalid, spent and
    locked ones raise `security_alert`.
  - PIN evidence follows decision/0.3 item 7: refused unless the store is
    encrypted; the guess counter belongs to the signer and survives re-enrolment;
    a salt is unique to its enrolment (registry claimed once at boot, a shared
    older salt refused for both); the proof reaches no log, answer or record.
  - A device may not enrol its own key (compared by key bytes) as its UV key.
  - Spent decision records are swept after their acceptance window.

  Remote approval (form 2) and `approverSigned` evidence are refused for now.

- Accept level-2 approvals signed for authentication (grant 0.5, approve-response 0.8, decision 0.3) ([#3464](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3464))

At key assurance level 2 or 3 an identity's `assertionMethod` lists only
  attestation keys, which may not sign Trust Task documents (VTI-KEY-081,
  VTI-VTA-009), so a level-2 identity could not sign an approval. The new task
  versions sign approvals with the operational key for `authentication`
  (VTI-KEY-089); this change is the receiving side (VTI-KEY-234, VTI-KEY-235).

  - Pins `auth/oob/grant/0.5`, `auth/oob/respond/0.5`,
    `auth/step-up/approve-response/0.8`, `task-consent/decision/0.3` and
    `vault/sign-trust-task/0.4` (pinned, not yet served).
  - `vta_sdk::trust_task_proof::required_proof_purpose` chooses the purpose by
    version: `assertionMethod` for the earlier versions, `authentication` for the
    new ones; any other version of an approval task is refused by the verifier
    and the signer.
  - The approval verifier refuses a key the signer lists under
    `keyRoles.authenticator`, and, for a signer that separates its keys by role,
    any key not under `keyRoles.operational` (VTI-KEY-234).
  - vti-oob-server serves respond 0.5 carrying grant 0.5 with the same recipient,
    freshness, context and replay checks, and refuses a key acting for someone
    else on every grant version (VTI-KEY-235).
  - The VTC serves respond 0.5, approve-response 0.8 and decision 0.3 and refuses
    a console or portal key on every approval; the VTA dispatches approve-response
    0.8 and decision 0.3, and a step-up hold names both 0.7 and 0.8.
  - `pin` decision evidence is refused for now: no executor outside the vault
    holds a PIN verifier.
  - The vault's `sign-trust-task` 0.1/0.2 path refuses an approval signed for
    `authentication` for every principal until 0.4 with its per-document user
    verification is served (VTI-KEY-089).

- **vta-sdk**: Pnm's post-quantum client identity holds an ML-KEM-1024 key ([#3443](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3443))

* build(deps): take affinidi-did-common 0.6.7 and affinidi-did-resolver-cache-sdk 0.11.4

  affinidi-did-common 0.6.7 carries and resolves an ML-KEM-512/768/1024 or
  X-Wing key under purpose E of a did:peer:2 (kept a Multikey on expansion),
  keeps a resolved service's short-form a/r, and bounds service lists; it
  requires affinidi-encoding 0.2.5. affinidi-did-resolver-cache-sdk 0.11.4
  leaves one ML-KEM / X-Wing key per did:peer:2 uncounted by its size guard.
  The floors are raised so both fixes are required, and the cache SDK's
  ml-dsa feature is turned on (no new crate: affinidi-did-common/ml-dsa is
  already on) so its one-ML-DSA-key allowance applies too: a post-quantum
  client did:peer:2 resolves on the default 1,000-byte bound.

  No VTI-side size override existed only for KEM keys. The
  MAX_RESOLVABLE_DID_BYTES overrides stay: they cover DID URLs, did:webvh
  and did:scid identifiers, did:peer:2s naming a did:peer mediator and DIDs
  with more than one post-quantum key of a kind.



### Fixed

- **vti-oob-server**: Hold refused auth/oob proves to a floor and read a key-role node's keys by role only ([#3473](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3473))

Two weaknesses every host of the shared crates inherited, found reviewing
  did-hosting's move onto vti-oob-server.

- **pnm**: A post-quantum identity carries a TSP key too ([#3474](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3474))

* fix(pnm): a post-quantum identity carries a TSP key too

  pnm auth upgrade-pq minted an identity with an ML-KEM-1024 key for DIDComm and only an X25519 key for TSP, so TSP to it, pnm's default, was sealed classically. It now also carries an MLKEM768-X25519 key. Running the command on an identity minted without it moves the session onto one that has it. Needs a mediator that resolves a DID with two key-encapsulation keys (0.71).

- **pnm**: Auth upgrade-pq goes through the VTA's mediator ([#3471](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3471))

* fix(pnm): auth upgrade-pq goes through the VTA's mediator

- DIDComm replies are authcrypt only, never sign-then-encrypt ([#3452](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3452))

affinidi-messaging-sdk up to 0.55 ignored `pack_encrypted`'s `sign_by`; from
  0.57 ([#3377](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3377)) it honours it, so every VTA, VTC, room-host and host-session reply
  that passed its own DID as signer became authcrypt(sign(plaintext)): a JWE whose
  plaintext is a JWS with no `from`. The browser wallet (vti-didcomm-js) binds the
  plaintext `from` to `skid` and refused every such reply ("authcrypt from
  (undefined) is not the DID of skid").

  DIDComm v2.1 makes authcrypt(plaintext) the default that SHOULD be used and says
  authcrypt(sign(plaintext)) SHOULD NOT be emitted; non-repudiation, where ever
  needed, is anoncrypt(sign(plaintext)).

  - `vti_common::didcomm_pack::pack_authcrypt` packs authcrypt and never signs;
    every production sender goes through it (vta-sdk, which cannot depend on
    vti-common, passes `None`), including the held-reply redelivery.
  - A census in both test binaries fails on any pack call that names a signer, on
    an unknown arity of a signing function, and reads every production file
    unless it gates itself test-only.
  - Receivers still accept signed authcrypt from older peers; nothing in the
    workspace relied on the signature. Outbox rows packed signed before the deploy
    are replayed signed until they expire.

- **vta-service**: Deliver the reply to a request that replaced the VTA's own keys ([#3451](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3451))

A request that replaces this VTA's own keys (vta/dids/upgrade raising its
  own identity, a posture change, a rotation or retirement of its own keys)
  ends the mediator session it arrived on before its answer is sent: that
  session was authenticated by a key now retired, and a retired key is used
  for nothing, a session it opened included (VTI-KEY-125). The TSP and
  DIDComm reply paths then refused to send on the ended session and dropped
  the reply, so the caller (pnm did-mgmt dids upgrade) waited forever for the
  outcome of a change already published.

  Sending the reply on the old session first would itself be a use of the
  retired key, so the reply is held instead: unsealed (the Trust Task
  document, or the unpacked DIDComm message) in a bounded store on the
  bridge (64 replies, ten-minute TTL), and the next session seals, signs and
  sends it with the keys it holds, those of the version the caller resolves
  (a verifier with the old document cached refreshes it on the failure,
  VTI-KEY-134). Covers every own-identity key change, as all of them end the
  session through the same path.

  vta-sdk waits six minutes for a posture change or raise (was two), long
  enough for the VTA to reconnect after the mediator's DID cache (300 s by
  default) accepts its new key. pnm's dids upgrade and dids posture bound
  each apply at 450 s and, when no answer comes, stop with a message that
  the change may have been published and to check pnm health and the DID's
  log, instead of hanging.

- **vta-sdk**: Close the session hub's remaining teardown gaps ([#3442](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3442))

Close the session hub's remaining teardown gaps (follow-up to #3432):

  - A hub shutdown never drops a claim whose attach is still registering: a claim
    carries `registering` until its profile is registered, and either the shutdown
    detaches it or the attach, seeing the shutdown, detaches it itself, so no
    profile or secrets are left behind.
  - An attach stays armed until it hands its identity over, so a connect cancelled
    at any await gives its claim, profile and secrets back.
  - A connect overtaken by a hub shutdown is refused (`HubError::ShutDown`) and its
    transport stopped and waited for; TSP connects and reconnects refuse on a shut
    hub too. A shut hub refuses an attach at once instead of settling first.
  - A claim whose detach task died is detached again rather than reported
    `AlreadyAttached` forever, on both the attach and detach paths.
  - A cancelled hub shutdown is settled for by the next connect of each DID, and a
    detach during a hub shutdown waits for it.



## [0.117.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.116.0...vta-sdk-v0.117.0) — 2026-12-20


### Added

- **vta-sdk**: 8,192-character DID task versions (trust-tasks-tf #1648) ([#3439](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3439))

* feat(vti-specs): pin the 8,192-character DID versions (trust-tasks-tf #1648)

  Pins auth/authenticate 0.5, auth/revoke-session 0.4 and keys/sign-document
  0.6 in vti-specs-core, and vta/dids/get 0.3 and vta/dids/resolve 0.3 in
  vti-specs-vta. Each raises its DID members to 8,192 characters;
  authenticate 0.5 keeps sessionKey at 4,096. The older bundles gain only
  their 'superseded by' deprecation notes.

- **vtc-service**: New communities default to key assurance level 2 ([#3432](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3432))

`vtc setup` (the wizard and headless `--from`) now sets up new communities at key assurance level 2 from the `vtc-key-roles` template; level 1 is an explicit opt-out (`--key-assurance 1` or `key_assurance_level = 1`).

  - Level 2 is refused before anything is minted when there is no `[messaging]`, when the VTA shares no TSP or DIDComm leg with the community, for did:webs (which stays level 1), for did:scid or `scid_also_known_as`, and when the VTA does not serve `vta/dids/attest/0.1`. Setup never drops to level 1 on its own.
  - A level-2 community gets an independent derivation root from the OS RNG (VTI-KEY-079, VTI-KEY-114), never overwritten.
  - Setup persists the community first, then writes its sign-attestation grant (acl/grant/0.3, VTI-ACL-111/112) as the setup admin DID, bounded and non-fatal, printing the `pnm acl` fallback. Both summaries say the grant ends with that admin DID.
  - The attest probe and the grant write follow the operator's transport choice, then TSP > DIDComm > REST, and shut their clients down on every path.
  - vta-sdk: a cancelled DIDComm or TSP connect now leaves no session behind. Its teardown runs once per attach and survives its caller, waits for the websocket transport to exit (bounded at 75s), and the next connect for the same DID settles on it first.

- **vta-service**: Serve the key-change lifecycle task versions with the declared held-key codes ([#3431](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3431))

* feat(vti-specs-vta)!: pin the key-change lifecycle task versions (vta/dids/_shared/0.6 §22)

  Pins, as additional versions beside the ones already pinned:
  vta/dids/upgrade/1.5, vta/dids/keys/retire/1.5, vta/dids/keys/revoke/1.5,
  vta/dids/posture/set/1.1, vta/webvh/dids/update/1.5,
  vta/webvh/dids/rotate-keys/1.1, vta/contexts/secrets/1.1,
  vta/contexts/secrets/changed/0.1 and vta/contexts/secrets/adopted/0.1.

  The re-pin also takes the registry's in-place draft edits to bundles
  already pinned: most change only their superseded note, but
  vta/contexts/secrets/1.0's keyType enum now names mldsa44/65/87,
  mlkem1024 and mlkem768x25519 (what the VTA already releases), so the
  generated enum gains variants. The superseded versions' generated types
  are now #[deprecated].

- **vta-service**: Attestation grants on initiator entries, bounded by their writing entry (VTI-ACL-111, VTI-ACL-112) ([#3419](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3419))

Implements trustoverip/dtgwg-vti-spec#200 (VTI-ACL-111, VTI-ACL-112, Appendix C.2) and the `vta/dids/attest/0.1` *Authorization* prose from trustoverip/dtgwg-trust-tasks-tf#1642. The bundle digest is unchanged, so there is no re-pin (`trust-tasks -C vti-specs-vta check` passes).

  ## What changes

  **1. `initiator` may hold a grant (VTI-ACL-111, Appendix C.2).**
  - A DID-qualified `sign-attestation` grant is now accepted on `initiator` entries as well as `application` ones. It is still refused on `reader`, `monitor` and `admin`, and an unqualified grant is still refused.
  - This applies at create, at update and at change of role. A change between `initiator` and `application` keeps the grant. A change to `reader`, `monitor` or `admin` that would keep a grant is refused. A write that changes the role and removes the grants together is accepted.
  - The shared rule is `operations::attestation_grants::require_grants_admitted`. It replaces `require_attestation_grants_on_application` and the `Role::Application` check in `acl_v0_3::qualified_attestation`.

  **2. The writer is an entry, not a subject (VTI-ACL-112).**
  - `AclEntry` gains `entry_id`. It is assigned at creation and carried unchanged by rotation (`swap_acl` clones the entry). A hand-off rollover passes it to the successor (`prepare_handoff`), and the successor also records the marker's bound in `AclEntry::handoff_bounds` (VTI-ACL-055).
  - `AttestationGrant` gains `writer_entry` (the writing entry's id) and `writer_unbound`.
  - A grant stated anew takes the writing party's stored entry as its writer. A party with no stored entry is refused when it writes, because its grant could never be honoured.
  - `did_attest::authorize` now checks the writer at every use, for every identity, not only the VTA's own. The check (`attestation_grants::writing_entry` and `holds_sign_attestation`) finds the writing entry by id, first under the subject that wrote the grant and then across the ACL if the writer has since rotated. The grant is honoured only while that entry is live, is an administrator holding `sign-attestation`, and reaches the identity's context; for the VTA's own identity it must have unrestricted act authority. Every hand-off bound on the entry must pass the same test.
  - A removed entry is never found again, so its grants stay dead. A re-enrolled subject gets a new id, so it does not revive them. An entry renewed by `acl/update` after it expired also takes a new id (VTI-ACL-087, 088).
  - `writer_is_unrestricted` (which looked the writer up by DID) and `may_confer_own_identity` are removed.

  **3. Rewrites by another party (VTI-ACL-053, VTI-ACL-112).**
  - `update_acl` and `change_role` now call `require_rewriter_holds_every_grant` on the resulting entry, inside their compare-and-swap loop. It refuses the write unless the writing party holds `sign-attestation` for the identity of every grant the entry will carry.
  - A grant the entry already held stays unchanged and keeps its writer. A grant for a new identity takes the writing party as its writer. Which is which is decided inside the compare-and-swap loop, against the row that attempt actually read (`attestation_grants::reconcile_stated_grants`). A retry after a concurrent removal therefore states the grant anew with the writing party as writer; it never puts back the removed grant with its old writer.
  - These are never refused: a write that only removes grants, an `acl/revoke` narrowing (`revoke_from_params`), removal of the entry, and the offline local-CLI principal.
  - `acl/change-role/0.3` now builds an `AttestationGrantWriter`.

  **3a. Restoring a grant that is not honoured.**
  - Under #200, "stated anew" means a grant for an identity the entry did not carry before the write. Restating a grant the entry already carries keeps it unchanged, writer included. Restoring a dead grant therefore takes two writes: remove it, then state it again.
  - `pnm acl update` gains `--remove-attestation-grant <did>` (repeatable). It reads the entry's grants, drops the named ones, and writes the rest. Naming a grant the entry does not hold is refused, not written as a no-op.
  - Only a true no-op is refused (`Forbidden`, VTI-ACL-112): an update that states exactly the grant set the entry carries (the same identities, the same count), changes nothing else, and restates a grant that is not honoured. The refusal prints the two exact commands.
  - Every other write is never refused for a dead grant it keeps. That includes removing one dead grant beside another, re-adding a grant beside a dead one, adding a new grant, and any narrowing. Such a write is judged only by the remove-only exemption and the rewriter check, and the kept grant is logged at `warn`.
  - A grant whose identity the caller cannot see is treated as unknown, never as dead.
  - **Remove-only means a grant actually goes.** The resulting grants must be a strict subset. So a no-op restatement is judged by the rewriter check (VTI-ACL-112: the party must hold every grant the entry carries) and is not exempt as vacuously remove-only.
  - A kept dead grant is logged (best effort, never refusing) before the remove-only return, so a removal that keeps one reports it too.
  - `reconcile_stated_grants` keeps an identity stated twice only once, so `[A, A]` over a stored `[A, B]` reads as a removal of B, not as the same grant set.
  - The same two commands are given by the boot alert and audit detail for an unbound grant (`server.rs`), by the `vta/dids/attest` refusal (`did_attest.rs`), by the community node's fixes (`vta_access.rs`, a new step before the seal command), and in `docs/03-vtc/community-rooms.md` and `docs/02-vta/did-templates.md`. All of them use `attestation_grants::restate_advice`, apart from the community node and docs, which spell out the same commands.
  - **Visibility.** The pinned AclEntry has no member for a grant's standing, so `render` still lists the grant as `sign-attestation@<did>`. It now also adds `ext["org.openvtc.unbound-attestation-grants"]`, which lists the grants with no writing entry. The wire shape is unchanged: this rides in `ext`, like the rooms and presentation-lifetime members. `AclEntryResponse::unbound_attestation_grants` reads it, and `pnm acl get`/`list`/`create`/`update` show such a grant as `NOT HONOURED`, followed by the two commands. One limit is documented: a grant whose writer lapsed *later* (expired, removed or narrowed) is not marked. Only a use, or a restating update, shows it.

  **4. Storage migration.** See *Migration* below.

  **4a. Smaller fixes from review.**
  - Offline `vta acl update --role` now applies `require_grants_admitted` (VTI-ACL-111), like the service does.
  - `AttestationGrant::legacy` is `#[cfg(test)]`.
  - Stale `may_confer_own_identity` references in `vta-cli-common` and `client_round_trip.rs` are removed.
  - `writing_entry` is not cached. Its docs say why: a stale index would honour a removed writer, and the common case is a single read.

  **5. Community node.**
  - `vtc-service/src/rooms/vta_access.rs` and `docs/03-vtc/community-rooms.md` now name the community's seal (`--attestation-grant <vtc-did>`) beside the room capabilities on its one `initiator` entry. They give the exact `pnm acl create … --role initiator … --attestation-grant <vtc-did>` command, plus `pnm acl update <vtc-did> --attestation-grant <vtc-did>` for an existing entry. For a grant that is not honoured, they give `pnm acl update <vtc-did> --remove-attestation-grant <vtc-did>` first.
  - `vta-cli-common`'s `cmd_acl_create` used to refuse `--attestation-grant` on any role but `application`. It now accepts `initiator` (`role_admits_attestation_grant`), and the refusal text names both roles. The `pnm` help text is updated to match.

  ## Migration (fails closed)

  Existing rows record a grant's writer by DID only. `vti_common::acl::bind_attestation_grant_writers` runs once at boot, before anything is served (`server.rs`, beside `state_purposes_on_every_entry`):

  1. Every entry without an `entry_id` gets a fresh one.
  2. A legacy grant is **bound** to the entry stored under its writer's DID only if all of these hold:
     - that entry is live;
     - it is not the grantee itself;
     - it was **created strictly before the grant was written** (`created_at < granted_at`).

     Otherwise the grant is settled as **unbound** (`writer_unbound = true`) and is never honoured until an administrator holding the capability states it anew. That covers: no entry under the DID (the writer was removed, rotated, rolled over, or was an offline or configured writer), an expired writer, and an entry created at or after the grant (the DID was removed and enrolled again, so it is a different entry).

  Why this choice:
  - A DID maps to at most one stored entry. The creation-time test excludes the case a row can show, re-enrolment after the grant, and the use-time check still re-reads the bound writer every time.
  - **Residual pre-upgrade cases.** A legacy row cannot show these, so a binding in these cases may name an entry that did not write the grant:
    - a writer that expired and was renewed by an update before this upgrade (the row keeps its `created_at`);
    - another entry rotated onto the writer's former DID (`swap_acl` keeps `created_at`);
    - clock skew between the grant's and the entry's time stamps.

    In each case the bound entry is an administrator that holds `sign-attestation` for the identity at every use, so the grant is never honoured beyond what that live entry could write itself. Legacy rows carry no renewal or rotation marker, so these cases cannot be tightened cheaply. They are recorded in the `bind_attestation_grant_writers` docs.
  - Settling is recorded on the grant, so a later boot can never bind it to an entry enrolled afterwards. The same applies to one renewed after expiry, which keeps its `created_at`.
  - `AttestationGrant::new` (the no-writer constructor) settles the grant as unbound immediately, so an offline-written grant is never bound by DID later.
  - Each unbound grant is logged at `warn` with `security_alert = true` and audited as `acl.attestation_grant.unbound` (outcome `denied`, with the reason and the two restoring commands in `detail`). Each bound grant is audited as `acl.attestation_grant.bound` (outcome `success`), so an operator can review every binding the migration made, not only the refusals.
  - If the migration itself fails, legacy grants have no writing entry and are not honoured. This follows the standing rule that anything retired or revoked is refused at every use.

  ## Deliberately stricter than the specification (not divergences)

  - **Flagged for a spec note.** Only an **administrator** writes a grant (`holds_by_role` requires `Role::Admin`). Appendix C.2 and VTI-ACL-112 ask only that the writer "holds `sign-attestation`". This check matters: `create_acl` admits an `initiator` through `require_manage`, and an initiator may now hold a grant. Without the check, a community's service process could create an `application` entry that carries its own seal, a re-delegation that VTI-ACL-053 and VTI-ACL-073 do not ask a node to admit. Test: `vti_acl_112_an_initiator_never_passes_its_grant_on`. Documented in `docs/02-vta/did-templates.md`. A successor or writer later reduced to a non-admin role stops counting as a writer.
  - A grant written by a rollover's predecessor stays bounded by the marker's recorded authority, including its recorded expiry, even if an administrator later widens the successor.

  ## Divergence register (Appendix F.1)

  This PR closes every divergence in the F.1 row for VTI-ACL-111 / VTI-ACL-112 / Appendix C.2 (observed 2026-12-19 at 25740d64a), so a spec PR can move it to F.7:

  1. **Closed.** The grant was refused on any role but `application` at create, update and change of role, so an `application` entry could not move to `initiator`. Now `initiator` admits the grant, and a change between the two keeps it.
  2. **Closed.** The community node's guidance gave its entry `initiator` and the room capabilities with no way to hold its seal too. The guidance now names the grant on the same `initiator` entry, with the exact command.
  3. **Closed.** The writer was re-checked at each use only for the VTA's own identity. Now every grant is checked, for every identity.
  4. **Closed.** The writer was recorded by subject, so it was not followed through its rotation. It is now an entry id carried by rotation and handed to a rollover's successor, bounded by the marker.
  5. **Closed.** A grant for the VTA's own identity whose writer was removed counted again if that DID was enrolled again. Removal and expiry are now final; a re-enrolled DID is a new entry.
  6. **Closed.** A grant kept unchanged by a later write of the grantee's entry was not checked against the party making that write. Such a write now needs the capability for every grant the entry keeps.

  ## Breaking changes

  - `vti-common`: `AclEntry` gains the public fields `entry_id` and `handoff_bounds`. It is not `#[non_exhaustive]`, so this is breaking for struct literals. `AttestationGrant` is `#[non_exhaustive]`; its new fields are additive.
  - `vta-service`: `update_from_params`, `change_role_by_subject` and `acl_v0_3::change_role` take an `Option<&AttestationGrantWriter>`. `did_attest::may_confer_own_identity` is removed.
  - Additive: `vta-sdk` gains `UNBOUND_ATTESTATION_GRANTS_EXT_MEMBER`, its `ext` helpers and `AclEntryResponse::unbound_attestation_grants`. `vta-cli-common` gains `attestation_grants_without` and `format_entry_attestation_grants`.
  - **Follow-up:** make `AclEntry` `#[non_exhaustive]`, so that the next field is not breaking. It is left out of this PR to keep its scope.

  ## Tests

  - **Review fixes:**
    - `vta_keys` end to end, through the write path, for the own identity and a non-own one:
      - a legacy unbound grant; restating it is refused with both commands;
      - remove it, then state it anew, through `update_from_params`;
      - the stored writer is the new entry, and `vta/dids/attest` honours it.
    - `acl_v0_3`:
      - a retry after a concurrent removal (injected by `write_hook`) states the grant anew with the writing party;
      - an initiator holding a grant never writes one, for its own identity or any other;
      - a grant with no writer is marked in `ext` and read back by the SDK.
    - `attestation_grants`:
      - `reconcile_stated_grants`;
      - a removal that restates the role's ceiling as a list is still only a removal.
    - `client_round_trip`: an entry-written grant is not marked.
    - Re-review: `vti_acl_112_a_dead_grant_never_blocks_a_change_of_the_grants` and `vti_acl_112_a_scoped_administrators_removal_is_not_refused`:
      - with two dead grants A and B, the no-op restatement is refused;
      - removing A, then B, lands;
      - re-adding A beside a dead B lands, with the writing party as A's writer;
      - adding C beside a dead B is refused only by the rewriter check (scoped admin) and otherwise lands;
      - a scoped admin's removals, including a grant for an identity it cannot see, land.
    - Third review:
      - `vti_acl_112_an_unseen_identity_reads_as_unknown_not_dead` pins `grant_is_honoured`'s `None` for an unseen identity, and that a scoped admin's no-op over one is refused by the rewriter check, not as a restatement;
      - `vti_acl_112_a_no_op_restatement_is_judged_as_a_rewrite`: refused for a party lacking the capability, passes for one holding it;
      - `vti_acl_112_a_repeated_grant_is_kept_once`;
      - the remove-only unit test covers keeping every grant.
  - **vti-common:** legacy binding (bound / re-enrolled / expired / missing / self-written, and a second run after re-enrolment binds nothing); a grant names its writing entry or none.
  - **`attestation_grants` (unit):** role admission (initiator and application admitted; reader, monitor and admin refused); the writer test (scope, own identity, expiry, narrowing, demotion); hand-off bound; the removal-only exemption.
  - **`acl_v0_3`:**
    - qualified grant on initiator and application, beside the room powers on initiator;
    - every role-change case: initiator↔application keeps the grant with its writer; to reader, monitor or admin is refused; a role change with the grants removed passes;
    - third-party rewrite refused without the capability (relabel, change of role, no-writer path), while remove-only, act-scope revocation and entry removal pass;
    - a grant stated anew takes the writing party, and an unchanged one keeps its writer;
    - an entry renewed after expiry takes a new id, while a live one keeps its id.
  - **`vta_keys`, end to end through `vta/dids/attest`, for both the own identity and a non-own one:**
    - an initiator grant is honoured;
    - it follows the writer's rotation;
    - it lapses when the writer is narrowed (and counts again when restored), expired or removed;
    - re-enrolling the writer's DID does not revive it;
    - an offline-writer grant is never honoured;
    - a hand-off rollover's successor carries the grant, and a successor narrowed past `sign-attestation` lapses it.
  - **`vta-cli-common`:** `--attestation-grant` is accepted on initiator and refused on admin, reader and monitor.
  - **`vtc-service`:** the room fixes name the seal command.

  ## Local runs (at 3e41bcc13)

  - `cargo fmt --all -- --check` and `cargo clippy --workspace --all-targets -- -D warnings` are clean. `python3 scripts/check-docs.py` passes.
  - `cargo nextest run --workspace --exclude vtc-service --exclude vtc-client`: 10,410 of 10,412 passed.
    - Two hit the 300 s cap under load, the same two as on every earlier run: `vta-backup` `restore_tests::every_backed_up_keyspace_survives_a_round_trip` and `vta-service` `audit_coverage::every_consequential_task_records_an_audit_entry`.
    - The audit test passes on its own under `cargo test` (23 s). The backup test passed on its own on an earlier commit (191 s); this PR doesn't touch `vta-backup`.
  - `cargo nextest run -p vtc-service -p vtc-client`: 4,266 of 4,266 passed.
  - Doc tests (workspace and VTC) pass.
  - The `release bump is large enough` check is a known misfire (`RELEASE_BOT_LOGINS` names the PR author). It is accepted, and no version is bumped.

- **pnm-cli**: Add `pnm did-mgmt dids upgrade` (vta/dids/upgrade/1.3) ([#3420](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3420))

* feat(pnm-cli): add `pnm did-mgmt dids upgrade` (vta/dids/upgrade/1.3)

  The posture refusal for a level-1 identity tells the operator to raise it
  with `dids upgrade`, but pnm had no such command. Add it: preview, show the
  plan, confirm, apply by previewId and wait out the step-up hold, as
  `dids posture` does. Defaults: level 2, previousKeys keep.

  - vta-sdk: UpgradeRequest + VtaClient::upgrade_did (upgrade/1.3)
  - vta-cli-common: cmd_did_upgrade
  - vta-service: the postureUnsupported message names the pnm command
  - docs: did-webvh-update raise section; vta-service CLAUDE.md



### Fixed

- **vta-sdk**: Hosts load the hybrid TSP (MLKEM768-X25519) key from released secrets ([#3435](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3435))

* fix(vta-sdk): hosts load the hybrid TSP (MLKEM768-X25519) key from released secrets

  With affinidi-messaging-sdk 0.59 a peer seals TSP to the MLKEM768-X25519
  key a DID publishes (the key `vta/dids/posture/set` mints for a managed
  identity under `hybrid` or `pq`, named by the TSPTransport service's
  `encryptionKey`, keys/_shared/0.5 section 10), and the receiver opens it
  only if its secrets resolver holds that key's seed. No host could load it:
  the seed has no multicodec (section 10.4), so `Secret::from_multibase`
  refused it, and `secrets_from_bundle`'s 32-byte pre-check also refused the
  64-byte ML-KEM-1024 seed.

  - `vta_sdk::did_key::secret_from_entry` (new): one released entry to a
    resolver secret, decoded by its `key_type` -- the X-Wing key from its
    32-byte seed via `Secret::from_mlkem768_x25519_seed`, ML-KEM-1024 and
    ML-DSA through their prefix, the classical keys as before.
  - `secrets_from_bundle` uses it, so `vti-witness`, `vti-voting-service`,
    `vta-hcp-client` and the SDK's bundle sessions load the X-Wing key (ML-DSA
    stays out of messaging sessions, as before).
  - `secret_from_key_response` (`fetch_context_secrets`, pnm's mediator
    console) chooses the X-Wing key by `key_type` too.
  - room-host's VTA identity (`onboarding::to_secrets`) failed outright on an
    X-Wing entry; it goes through `secret_from_entry`.
  - vta-sdk's `didcomm` feature enables affinidi-secrets-resolver directly, so
    its `mlkem768-x25519` feature is compiled in without relying on another
    crate turning it on.

  The VTA itself is unchanged: `posture/set` refuses the own identity
  (OWN_IDENTITY_POSTURE_REFUSAL), and the VTA's mediator session carries only
  its own DID's secrets.

- **vta-sdk**: Read a DIDCommSession's one inbound subscriber all the time ([#3440](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3440))

* fix(vta-sdk): read a DIDCommSession's one inbound subscriber all the time

  A DIDCommSession took two delivery-layer subscribers, one per protocol,
  each read only when its own consumer called in: the DIDComm inbox by
  receive_next, the TSP leg while a TSP request was waiting. Subscribers are
  a broadcast with a 256-frame buffer, and the delivery layer acks a frame
  only once every subscriber has taken it.

  A long-running client that only sends TSP requests never calls
  receive_next. Every TSP frame was copied into the unread DIDComm inbox
  too, so after 256 of them it was full for good. Each frame after that was
  left unacked at the mediator and offered again on every pickup to a
  subscriber that could never take it: the mediator's queue for the DID grew
  without bound and the client's requests timed out until the breaker
  reported RepliesNotArriving. Seen on a VGI bridge: 9,800 reply timeouts in
  a row over a week, the mediator queue growing by a reply a minute.

  The session now takes one subscriber and spawns a pump (session_inbound)
  that reads it for the life of the session and routes each frame as it
  arrives: a TSP reply to its waiting request, a TSP or DIDComm push into
  its own bounded queue for receive_next_tsp / receive_next. The
  subscriber's buffer is drained whether or not anyone reads pushes, so
  nothing a consumer does can hold up the session's acks. A full push queue
  drops its oldest entry with a warning: a push nobody reads is lost after
  256 newer ones, rather than stalling the session. The public API is
  unchanged; shutdown aborts the pump and closes the queues, and an ended
  inbound stream still surfaces as an error (reconnect), never as idle.

  tests/e2e tsp_unread_inbox floods a session with 300 TSP documents nobody
  reads and asserts the mediator holds nothing for it afterwards: 47 left
  before this change, 0 after. It reads the test mediator's store through
  affinidi-messaging-mediator-common 0.68, already in the graph through the
  test mediator.

- **vta-service**: Accurate attestation-grant warnings and refusals (VTI-ACL-112) ([#3430](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3430))

Follow-up to #3419: the three LOW review items it left open, in `vta-service/src/operations/attestation_grants.rs` (VTI-ACL-112). A removal is still never refused.

  ## 1. The kept-dead-grant warning logged for writes that never landed

  `warn_kept_dead_grants` ran inside `require_rewriter_holds_every_grant`. That put it before the rewriter check and inside `update_acl_as`'s compare-and-swap retry loop. As a result:
  - a write that the check then refused still logged "write keeps a … grant that is not honoured";
  - a write that lost a race logged the warning once per attempt.

  The warning is now emitted by `update_acl_as` after the compare-and-swap lands. It is judged against the row the landed write replaced, under the same exemptions as before: grants stated, not a revocation, not the offline principal. It stays best effort, never refuses, and returns the identities it reported.

  ## 2. A no-op restatement's refusal didn't say it was a no-op

  The CLI already refuses `--remove-attestation-grant X` for a grant the entry doesn't carry (`attestation_grants_without`). The server can still receive a no-op in two ways:
  - the CLI reads `[A, B]` and sends `[A]`, while a concurrent write removes B. The retry then sees `[A]` → `[A]`;
  - any SDK or Trust Task client restates the grant set.

  The rewriter check refused this with "Remove the grant in this write, or ask an administrator…". It now says:
  - the write changes no grant, so there is nothing to remove;
  - the restatement is still a write of the entry by another party, refused because the caller doesn't hold sign-attestation for the named identity.

  ## 3. "Ask an administrator who holds the capability" when no such administrator can exist

- **vta-service**: Report a DID's key assurance level from its published document ([#3424](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3424))

* fix(vta-service): report a DID's key assurance level from its published document

  `vta/dids/get` and `vta/dids/list` reported `level: 1` for every did:webvh,
  did:scid:vh and did:webs identity: the summary engines hard-coded it, from
  before any identity here could be a key-role identity. So an identity raised
  by `vta/dids/upgrade` (or created at level 2 by `vta/dids/create`) was listed
  as level 1, while its signing and key agreement key ids, read from the same
  document, already named the new role keys.

  No level is stored beside the record, so nothing was left unwritten by the
  raise: the level is now read on every answer from what the identity's
  current document declares in `keyAssurance` (VTI-KEY-194, VTI-KEY-197;
  level 1 where it declares none), the same stored log the key ids and the
  level-1 gates read. The log is the published one (Remote-First R2.1), so the
  level changes exactly when the raise's entry is published, and no copy can
  go stale. An unreadable `keyAssurance` is reported as a fault rather than
  guessed to be level 1 (CONVENTIONS §3.1). A did:webs identity without role
  keys is level 1; one with them reports what the document its key event
  stream derives states (shared with the custodian bindings).

  No gate read the wrong level: `webvh/dids/update/1.x`, `rotate-keys/1.0`,
  the single-key create, deactivate and the posture raise check all branch on
  the document (`is_single_key_identity` / `check_key_role_identity`), never on
  the summary. An identity already raised reports its true level as soon as
  the VTA runs this build; nothing needs migrating.



## [0.116.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.115.0...vta-sdk-v0.116.0) — 2026-12-18


### Added

- **vta-service**: Retire a data room through its owner (rooms/owner/retire/0.1, VTI-VTA-021) ([#3406](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3406))

The room's owner ends a data room for good through the VTA holding its keys
  (rooms/owner/retire/0.1, trust-tasks-tf #1638; VTI-VTA-021, VTI-KEY-064):
  the final revocation list (every live entry plus one room withdrawal)
  delivered to every host named, the room's did:webvh deactivated, collection,
  watches and group state ended, and every room key destroyed. Authority is the
  room's own chain, exactly as rooms/owner/revoke — never delete-identifier or
  context-admin authority over the room's DID.

  The named key must be the room's own (matched by key material against an
  assertionMethod method the room's held document lists), else noSigningKey.
  The room's keys are marked retiring as the first write and refused at every
  door from then on (signing of every kind, export, key agreement, derivation,
  the log's update keys; re-checked after signing); collection for the room DID
  stops the moment the marks are written. Only a crate-private RetirementPass
  admits the room's keys, for the final list and the deactivation alone. The
  retirement record makes every other rooms/owner/* act refuse; a repeat answers
  from the record, and a part-finished retirement resumes without signing a
  second list or entry. room_list_delivery is the one retry owner for the
  list's deliveries and a hosted deactivation's publish.

  The final list, rooms/owner/revoke and group/remove name the verification
  method the room's held document lists the key under (revocation::list_method,
  sign_next_as), no longer #key-1 by assumption; the released sign_next keeps
  its signature.

- **vta-sdk**: DetachedTrustTasks — sign a request and verify its reply for a transport the caller carries ([#3407](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3407))

For a caller with its own confidential path to the VTA, such as a mediator the VTA is self-mediated through (affinidi-messaging-mediator#438): signs the request document and verifies the reply (threadId = request id, type, VTA proof) exactly as a connected VtaClient does, with no transport inside. Adds context_secrets_request / open_context_secrets_reply for the bundle integration::startup fetches. Additive; no existing API changes.



## [0.115.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.114.0...vta-sdk-v0.115.0) — 2026-12-18


### Added

- **vta-sdk**: Post-quantum client did:peer, hybrid holder proofs and pq sessions ([#3399](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3399))

* feat(vta-sdk): post-quantum client did:peer and hybrid holder proofs

  A pq VTA requires a request that changes a posture or creates an
  identity to carry a verifying ML-DSA proof from the issuer's own DID
  (vta/dids/_shared/0.5 §21.5, pqRequired). A did:key holds one key, so a
  client on one cannot sign that request.

  - HolderKey::with_ml_dsa_65: the holder also signs with an ML-DSA-65
    key of the same DID (VTI-KEY-103), and every proof it makes becomes a
    proof set of its classical proof and an mldsa65-jcs-2024 one
    (framework SPEC §4.7.4). signs_post_quantum says which.
  - did_peer::mint_pq_client_peer: a did:peer:2 with an Ed25519
    verification key (#key-1), an X25519 key-agreement key (#key-2) and an
    ML-DSA-65 verification key (#key-3), no service; about 2,700
    characters, inside auth/authenticate/0.4's 4,096.
    pq_client_holder_key builds its hybrid holder key.

  The set verifies all or nothing through the resolver that resolves
  did:peer with no I/O. Sessions and pnm move onto it in follow-ups.



### Fixed

- **vtc-service**: Attest invitation credentials through the VTA at level 2 (VTI-KEY-080) ([#3401](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3401))

## Why

  trustoverip/dtgwg-vti-spec#195 (merged) made an invitation issued as a verifiable credential an **attestation artefact** (VTI-KEY-080 item 5). Before it, VTI-KEY-081 put invitations on the operational key, and VTI-KEY-107's request checks for an `authentication` proof are ones an invitation can never meet.

  The community signed level-2 invitations with its operational key but checked presented invitations under `assertionMethod`, so it refused every invitation it issued at level 2. This was the open Appendix F row, and the last blocker before VTC setup can default to level 2.

  ## Change

  - **Signing:** `credentials::dtg::finalize` attests every credential through `Issuer::attest`, invitations included.
    - **Level 1:** unchanged (the one key, same bytes).
    - **Level 2 or 3:** the VTA signs the invitation with the attestation key through `vta/dids/attest`, as it signs membership credentials.
  - **The verifier is unchanged.**
  - **Slot handling:** the ambiguous-failure handling from #3397/#3398 now applies to invitations. A VTA failure that may have signed keeps the status-list slot.
  - **Docs:** `docs/03-vtc/credentials.md`, the key-roles design note and the issuer census message are updated.



## [0.114.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.113.0...vta-sdk-v0.114.0) — 2026-12-17


### Added

- **vta-service**: Provision-integration mints key-role templates at level 2 ([#3378](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3378))

provision-integration accepts a schemaVersion 3 key-role template and
  mints a level-2 did:webvh integration through the VTA's own key-role
  creation (preview, claim, publish, commit). Authority is unchanged: an
  admin of the target context.

  The operator's out-of-band context grant stands as the step-up (decision
  D5, VTI-KEY-180 SHOULD) only when the caller is the holder the signed
  request names: a ProvisioningGrant made by ProvisioningGrant::for_holder,
  constructible only in provision-integration. A relayed request, by a
  super-admin or a context admin, is refused before anything is minted, as
  is a key-role template through the offline `vta bootstrap
  provision-integration`.

  The creation is recorded (dids_plans, provision:<holder>\0<nonce>) before
  its claim, so a resubmission of the same signed request resumes it -
  claims, re-publishes, commits or returns the committed identity - and
  never mints twice (R2.1). The record goes when the bundle is sealed; a
  spent nonce is refused before the mint. A failure between commit and
  seal is audited.

  The bundle is a new additive SealedPayloadV1 variant,
  template_bootstrap_key_roles, carrying only the operational and
  messaging keys (ML-KEM-1024 when the template has one), sealed at the
  version the request names. It never carries an attestation key, the
  update key or its successor (VTI-VTA-033, VTI-KEY-110/111/115); the
  producer and both openers check it (check_deliverable), and the bootstrap
  printers run the check before printing. The readback checks the published
  publicKeyMultibase against the key. The vta-sdk opener and the VTC setup
  accept it; the VTC default template is not switched. Level-1 templates
  are untouched.



### Fixed

- **vta-tee**: Refuse a level-1 mint over an interrupted level-2 first boot; state the level-2 grant's risk ([#3385](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3385))

Follow-up to #3382's review.

  - vta_tee::did_autogen's level-1 path refuses (security_alert) only when
    the vta context's DID carries the own-raise marker, read through
    vta_webvh::webvh_store::own_raised: an interrupted level-2 first boot
    is never re-minted at level 1, and is adopted at level 2. An interrupted
    level-1 first boot (no marker) mints again with a plain warning; nothing
    is published before tee:vta_did commits. tee:vta_did and the KEYS copy
    of tee:did_log are written in one batch (the context lives in another
    keyspace, so it is written first, as commented). vta-tee now depends on
    vta-webvh (layer 4); the crate map and the keyspace owner census are
    updated.
  - The printed level-2 provisioning grant stays a full super-admin
    (`pnm acl create --did <did> --role admin --expires 1h --handoff`):
    the hand-off successor is capped at the setup key's capabilities
    (VTI-ACL-055), so narrowing it would starve the integration's long-term
    admin, and super-admin authority is role plus scope, not capabilities.
    Every place that prints it now adds a one-line risk note
    (vta_sdk::provision_client::grant::SUPER_ADMIN_GRANT_RISK).
  - A vta-service test pins provisioning_refusal's text to the SDK's
    is_attestation_refusal recogniser.
  - The SDK's delete-then-create fix names its scope ("for a setup DID
    scoped to one context"), and vtc setup says first, at level 2, that the
    VTC does not support a level-2 VTA yet and recommends a level-1 VTA.



## [0.113.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.112.0...vta-sdk-v0.113.0) — 2026-12-17


### Added

- **vta-sdk**: Verify Trust Task proof sets, all or nothing (trust-tasks-rs 0.47, messaging-sdk 0.57) ([#3377](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3377))

* chore(deps): trust-tasks-rs 0.47 / trust-tasks-proof 0.49 and did-common 0.6.6

  TrustTask.proof is now a ProofOrSet (framework SPEC §4.7.4). Signers wrap
  their one proof with .into(); the messaging/account/update document is
  built as JSON, since its payload type is the messaging SDK's and is
  generated for that SDK's own trust-tasks-rs.

  affinidi-did-common 0.6.6 brings posture::crypto_posture, which the
  proof-set verifier reads.



### Changed

- **vtc-service**: Move trust_tasks, rooms, git_ns, vetting, registry, join, credentials and ceremony off chrono ([#3373](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3373))

* refactor(vtc-service): move trust_tasks, rooms, git_ns, vetting, registry, join, credentials and ceremony off chrono

  Replace chrono with std SystemTime/Duration, affinidi-time and the
  vti-rooms clock helpers (incl. Day) in these modules, their unit tests
  and the tests/it files that exercise them. Stored, wire and signed forms
  are unchanged: SystemTime fields use affinidi_time::serde_rfc3339(_option)
  (RFC 3339, Z, 0/3/6/9 fraction digits), dates use Day (YYYY-MM-DD), and
  offset forms chrono wrote with to_rfc3339() keep +00:00 through the new
  vta_sdk::tt_time::stamp_offset. EnrolmentRecord.labels gets a small serde
  module so its (label, instant) pairs keep their string form. Windows,
  backoffs and expiries use saturating clock arithmetic; earlier-than cases
  are handled explicitly, and a negative GCS expires_in is treated as
  already expired rather than wrapping.

  Trust-task handlers for community events, bookings, badges, boards,
  elections, directory, groups, notifications, resources, members,
  signing keys, wallet sessions, oid4vp and events stay on chrono because
  they work on types in modules owned by the parallel change; calls into
  those modules convert at the call site only.

  Fixture tests (old chrono-written JSON round-trips byte-identically):
  - git_ns::model::tests::stored_git_ns_records_written_by_chrono_round_trip
  - git_ns::bridge::tests::stored_job_and_mirror_records_written_by_chrono_round_trip
  - git_ns::role_map::tests::a_stored_report_written_by_chrono_round_trips
  - git_ns::pr_gate::chrono_fixtures::an_unenforced_notice_written_by_chrono_round_trips
  - registry::model::tests::stored_records_written_by_chrono_round_trip
  - registry::health::chrono_fixtures::a_stored_health_snapshot_written_by_chrono_round_trips
  - join::chrono_fixtures::a_stored_join_request_written_by_chrono_round_trips
  - join::storage::chrono_fixtures::stored_join_records_written_by_chrono_round_trip
  - credentials::invitation_registry::chrono_fixtures::a_stored_invitation_written_by_chrono_round_trips
  - credentials::invitation_verify::chrono_fixtures::a_consumed_invitation_written_by_chrono_round_trips
  - credentials::present_challenge::chrono_fixtures::a_stored_challenge_written_by_chrono_round_trips
  - credentials::lifecycle::chrono_fixtures::lifecycle_records_written_by_chrono_round_trip
  - vetting::pcs::chrono_fixtures::stored_pcs_records_written_by_chrono_round_trip
  - vetting::pcs_challenge::chrono_fixtures::a_stored_challenge_written_by_chrono_round_trips
  - vetting::pcs_event::chrono_fixtures::a_stored_event_request_written_by_chrono_round_trips
  - vetting::pcs_issue::chrono_fixtures::stored_enrolment_records_written_by_chrono_round_trip
  - vetting::revocation::chrono_fixtures::a_stored_revocation_notice_written_by_chrono_round_trips
  - tt_dates::tests::a_full_date_reads_and_writes_back_unchanged
  - vta_sdk::tt_time writes_the_forms_chrono_wrote (stamp_offset)

  Text changes:
  - Error and log messages that printed a chrono DateTime with Display
    (credentials lifecycle, ingress, invitation_verify, present_challenge,
    pcs_issue, git_ns bridge, rooms storage_auth) now use display_utc,
    which drops fractional seconds.
  - RFC 3339 parse error details come from affinidi-time, and remote
    timestamps are parsed strictly as RFC 3339.
  - vetting pcs tick lengths refuse negative components.



## [0.112.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.111.0...vta-sdk-v0.112.0) — 2026-12-16


### Added

- **vta**: Keys/sign-http-message — RFC 9421 HTTP message signatures from a VTA-held key ([#3341](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3341))

Serves keys/sign-http-message/0.1 (trustoverip/dtgwg-trust-tasks-tf#1574,
  pinned from its branch until it merges): an RFC 9421 HTTP message signature
  over a request or response, from an Ed25519 (`ed25519`) or P-256
  (`ecdsa-p256-sha256`) key that never leaves the VTA. These are the only two
  key types this VTA holds that the HTTP Signature Algorithms registry names.
  There is no P-384 key type, and ML-DSA has no registered algorithm, so any
  other key is refused as keyTypeUnsupported.

  The task is constrained, not opaque (VTI-VTA-004/005/007). The producer sends
  each covered component's identifier and its canonicalised value. The VTA:

  - checks each component: its name, the message type, its parameters,
    duplicates and the form of its value;
  - requires `@authority` or `@target-uri` to be covered, otherwise
    originNotCovered;
  - writes `created` from its own clock, and writes `expires`, `alg` and
    `keyid` itself (by default `keyid` is the key's DID URL);
  - builds the signature base itself, and signs it as ProtocolDefined through
    the audited chokepoint.

  Content is covered only through `content-digest` (RFC 9530). The audit row
  names the algorithm, origin, component names, tag, `created` and the SHA-256
  of the base, and never a component's value (VTI-VTA-006).

  - vta-signing: `http_sig` (prepare / finish / sign / verify). It reproduces
    RFC 9421 B.2.6 and the specification's example byte for byte, and verifies
    B.2.4. FormatRefusal gains ComponentInvalid { index, reason } and
    OriginNotCovered. FormatRefusal is exhaustive on purpose, so this is
    breaking.
  - vti-common / vta-sdk: new Capability::SignHttpMessage (`sign-http-message`,
    upstream `signHttpMessage`). Every role that derives `sign` derives it, and
    it is a persona-signing capability. `sign` is not accepted in its place,
    as with sign-jws.
  - vta-sdk: TASK_KEYS_SIGN_HTTP_MESSAGE_0_1 (classified ReadOnly),
    protocols::key_management::sign_http_message, and
    VtaClient::sign_http_message / sign_http_message_with.
  - vta-service: the operation, the handler with its declared refusal codes
    (componentInvalid carries `details.index`), dispatch, key-name and
    vocabulary lists, and conformance.
  - vti-mcp-common: keys/sign-http-message is Sensitive.
  - vti-specs-core: pins keys/sign-http-message/0.1 and re-pins device/list/0.3
    and device/register/0.2, whose shared Capability enum now registers
    signHttpMessage (appended), so a device listing publishes it rather than
    carrying it under ext. The re-pin also brings in trust-tasks-tf #1571's
    signAttestation, which is now published instead of being carried under
    ext.

- Serve vta/dids/attest/0.1 and route attestation signing through it (VTI-VTA-009) ([#3337](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3337))

Serve vta/dids/attest/0.1 (tf#1568) and route every attestation signature
  the VTA makes through it (VTI-VTA-009, VTI-VTA-006, VTI-KEY-080, VTI-KEY-103):
  parse the artefact, sign with every active attestation key as one proof set,
  record and audit before answering. Register sign-attestation (vti-spec#189
  Appendix C.2). At key assurance level 2 or 3, credentials/issue and
  provisioning sign as their caller, so provisioning needs unrestricted act
  authority or a DID-qualified grant written by one. The internal key loaders
  refuse attestation and update keys.

- **vta**: Serve vta/webvh/dids/update/1.3 — ML-KEM-1024 key and hybrid DIDComm profile on an existing did:webvh ([#3336](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3336))

* build(vti-specs-vta): pin vta/webvh/dids/update/1.3

  Pins vta/webvh/dids/update/1.3 (trust-tasks-tf #1570: mlKem1024KeyAgreement,
  pqHybridDidcomm, mlKemKeyNotHeld, pqHybridKeyUnavailable) beside 1.0 - 1.2,
  vendored with the trust-tasks CLI from trusttasks.org. 1.0 - 1.2 are
  re-vendored because their bundles now state they are superseded by 1.3;
  nothing else in them changed.

- **vta**: Serve vta/webvh/dids/update/1.2 — list or remove the derived X-Wing key-agreement key ([#3333](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3333))

A community minted before vtc-host carried an X-Wing key publishes none, so
  a VTA at sealed-transfer floor 2 refuses it. `update/1.2`
  (trustoverip/dtgwg-trust-tasks-tf#1569) adds `xwingKeyAgreement`. It lists
  or removes the `XWingKeyAgreementKey2026` method whose key the VTA derives
  from the DID's X25519 key-agreement secret (keys/_shared/0.2 CONVENTIONS §7).
  The caller never computes or sends the key.

  - `true`: the document must list exactly one X25519 key-agreement method
    whose secret this VTA holds (else `xwingKeyUnavailable`). Any X-Wing
    method publishing another key is replaced. The derived key is listed
    under `keyAgreement` after every other entry, so a stack taking the first
    entry that decodes as X25519 never takes it, and the term is defined in
    `@context`.
  - `false`: every X-Wing method, its references and the term are removed.
  - Asking for what the document already has is `noChange`. A change rotates
    the update key, as `document` does. The response reports
    `xwingKeyAgreement` as published.
  - Without the flag, a supplied document (any version) must list an X-Wing
    method after the X25519 key, as well as publish the derived key
    (item 4).
  - 1.2 extends 1.1 and is served by the same handler. `gated_as` now follows
    a chain, so an approval rule naming 1.0, 1.1 or 1.2 gates 1.2.

- **vta-sdk**: Verify a VtaAuthorizationCredential's proof set by the VTA's DID document (VTI-KEY-100 - VTI-KEY-102, VTI-KEY-222) ([#3328](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3328))

* feat(vta-sdk): verify a VtaAuthorizationCredential's proof set by the VTA's DID document (VTI-KEY-100 - VTI-KEY-102, VTI-KEY-222)

  A VTA at key assurance level 2 signs with every attestation key as a
  proof set (VTI-KEY-103). verify_vta_authorization_credential reads
  `proof` as one object and verifies it against one Ed25519 key, so it
  refuses every such credential, and it cannot tell which role the key
  holds. Consumers pin vta-sdk, so the release that accepts sets must ship
  one named release before any VTA emits them (PQC step 9, decision D).

  - New provision_integration::credential::
    verify_vta_authorization_credential_against(vc, vta_did, vta_document,
    clock_skew). It takes the pinned VTA DID and its current document, and
    checks:
    - issuer and document id are the pinned DID;
    - the proof block is one proof or a set; a proof under an unaccepted
      suite is not evaluated, and at least one is (VTI-KEY-102);
    - every evaluated proof is assertionMethod and by the issuer
      (VTI-KEY-103), names a method listed under assertionMethod
      (VTI-KEY-100), names a method bound to attestation where the document
      binds key roles (VTI-KEY-101), and verifies under the key the document
      publishes for it. One failure refuses the credential (VTI-KEY-102);
    - where attestation keys of more than one algorithm are bound, a proof
      under each accepted algorithm is required (VTI-KEY-222);
    - a document declaring level 2 or 3 without an attestation binding is
      refused.
    A level-1 single proof verifies as before.
  - verify_vta_authorization_credential is deprecated in favour of it.
  - template_verify::verify_template_bootstrap judges the bundle's VC by
    vta_trust.vta_did_document through the new function. It no longer
    pulls one Ed25519 key out of the document by fragment, which did not
    check that the method was the pinned VTA's or that it was listed under
    assertionMethod. pnm bootstrap and vta-service's bootstrap_cli move
    with it.

- **did-templates**: Vtc-host publishes an X-Wing key-agreement key ([#3331](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3331))

* feat(did-templates): vtc-host publishes an X-Wing key-agreement key

  A community minted from the built-in `vtc-host` now publishes an
  `XWingKeyAgreementKey2026` method (`pq-ka`, `#key-3`), derived from its
  X25519 key-agreement secret (keys/_shared/0.2 CONVENTIONS §7), so a VTA seals
  its short-lived storage credentials under sealed transfer v2
  (external/credentials/issue/0.4). Before this, no default community
  published one, and a VTA with `[crypto] min_sealed_transfer_version = 2`
  refused every community.

  - The X-Wing method is listed after the X25519 one under `keyAgreement`.
    TDK's TSP resolver takes the first method that decodes as an X25519
    multikey, and an X-Wing key has no multicodec prefix. The document defines
    the type in `@context`.
  - `vtc-host-classical` (did:webs) also drops `pq-ka` and the term: a did:webs
    key state cannot carry a derived key.
  - New: a `vta-service` test mints `vtc-host` through `create_did_webvh` and
    runs TDK's real TSP resolver (`affinidi-tsp`, a dev-dependency already in
    the tree) and DIDComm key negotiation on the published document. Both still
    find the X25519 key.

  Upgrade note: a community that publishes an X-Wing key refuses a v1 answer,
  so mint from `vtc-host` only at a VTA serving external/credentials/issue/0.4
  (Fig pins 0.3). Existing communities are unchanged until their DID gains the
  key; that update is a follow-up (`vta/webvh/dids/update/1.2`, spec first).

- **sealed-transfer**: Trust Tasks carry the v3 ML-KEM-1024 recipient key ([#3327](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3327))

The follow-ups to sealed transfer v3 (#3270, trust-tasks-tf #1558): every
  Trust Task that names a sealed-transfer recipient now carries an ML-KEM-1024
  key at its new version, so v3 is reachable end to end.

  - provision/integration/0.5: the holder's VP carries `mlKem1024Key` under its
    proof; the VTA seals v3 to it, and the holder refuses any other version. A
    VP naming both `kemKey` and `mlKem1024Key` is refused.
  - vta/attestation/mnemonic-export/1.3: a request may carry `mlKem1024Key`
    (at most one KEM key); the seed is sealed v3 to it.
  - keys/import-wrapping-key/0.3: the wrapping key publishes `mlKem1024Key`
    beside `kemKey`; the custodian opens v1, v2 and v3. Producers seal v3 when
    it is present (`Recipient::for_published_key`), and the DidSigned v3
    assertion binds the wrapping key's ML-KEM key.
  - vtc/storage/credentials/recipient/0.4: the community publishes an
    ML-KEM-1024 key derived from its signing seed and opens v3 blocks; `cnm`
    asks 0.4, then 0.3, then 0.2.
  - `RequestedSuite::V3`, and v3 in `open_bundle_by_version`.
  - `--suite v1|v2|v3` on `vta`/`pnm bootstrap provision-request` and
    `bootstrap request` (`cnm` too); `ProvisionRequestBuilder::sealed_transfer_v3`.
    Requests stay v2 by default: v3 is opt-in.
  - `[crypto] min_sealed_transfer_version = 3` is accepted, with a boot warning
    naming what it refuses (every external credential among them: no DID
    publishes an ML-KEM-1024 key to seal to).
  - Docs: the floor (security model, post-quantum design note), the suite
    choice in provision-integration, and the VTC note on storage credentials:
    the floor that matters for a `vta` config is the community's VTA's, which
    at 2 refuses a community whose DID publishes no X-Wing key.

- **vta-signing**: Data Integrity proof sets, one assertionMethod proof per attestation key (VTI-KEY-103) ([#3326](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3326))

* feat(vta-signing): Data Integrity proof sets, one assertionMethod proof per attestation key (VTI-KEY-103)

  A node may sign an attestation artefact with every attestation key, an
  Ed25519 key and its ML-DSA-44 sibling alike, as a proof set
  (VTI-KEY-103). vta-signing made single proofs only.

  - di::prepare_proof_set builds one proof configuration and its hash data
    per ProofSetMember (suite, verification method). Every proof is
    assertionMethod (PROOF_SET_PURPOSE) and carries one created. Each is
    made over the document without proof and has no previousProof, so it
    is exactly the proof prepare_document makes for its key alone, and it
    keeps its suite's proofValue base.
  - It refuses, signing nothing: a document that already carries a proof
    (ProofPresent: a set is made whole, never added to), an empty set, a
    verification method named twice, and a document RFC 8785 cannot
    canonicalise.
  - di::finish_proof_set writes proof as an array, one signature per
    member. di::sign_proof_set does all three in one call, each suite
    decided by its key.

  The code is pure and uses only the four suites the crate already
  implements. FormatRefusal is unchanged. Nothing in the VTA emits a set
  yet: its attestation signing waits for the upstream Trust Task
  (VTI-VTA-009).

  vta-sdk's proof-set verifier is tested against these sets. Both suites
  verify under VTI-KEY-222, either proof stripped is refused, and the set
  verifies in either order.



### Fixed

- **vta-sdk**: Require vta-signing 0.3.1 ([#3334](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3334))

vta-sdk 0.111.0 calls vta_signing::did_key_vm, which vta-signing 0.3.1 added ([#3315](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3315)), but required vta-signing 0.3, so a consumer whose lockfile already held vta-signing 0.3.0 failed to compile vta-sdk (seen in affinidi-messaging-mediator #423). Raise the floor to the release that has the function.



## [0.111.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.110.0...vta-sdk-v0.111.0) — 2026-12-15


### Added

- **vta-sdk**: Sealed transfer v3 over ML-KEM-1024 ([#3270](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3270))

Adds sealed transfer v3: recipients over pure ML-KEM-1024 HPKE (KEM 0x0042), HKDF-SHA384 and AES-256-GCM, info `vta-sealed-transfer/v3`. v3 openers refuse v1/v2 bundles and vice versa.

  New `[crypto_policy] min_sealed_transfer_version` floor, checked before the bundle id is consumed and applied by the offline producers too; `3` is refused at boot until a Trust Task carries a v3 key. Golden vectors in `vta-sdk/tests/fixtures/sealed_transfer_v3.json`.

- **sdk**: Open a sealed bundle with the suite its own request asked for ([#3322](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3322))

#3184 made sign_ephemeral() ask for sealed transfer v2 by default, but each
  consumer still chose open_bundle (v1 only) or open_bundle_v2 by hand, and a
  consumer that kept open_bundle failed with "unsupported version: 2".

  - RequestedSuite (V1 / V2, non_exhaustive, persisted as "v1" / "v2") names
    the suite a consumer's request asked for, so it can be kept beside the
    32-byte seed between phases.
  - open_requested_bundle(seed, suite, ..) derives the X25519 or X-Wing secret
    from the seed and opens with that suite. A v2 request still refuses a v1
    bundle (Downgrade, post-quantum design note 5.3).
  - requested_suite() on both BootstrapRequest types and on
    SignedEphemeralRequest, and SignedEphemeralRequest::open_bundle, which
    checks the bundle id and then opens by the request's suite.
  - open_bundle / open_bundle_with_policy now refuse a v2 bundle with
    SealedTransferError::PostQuantumBundle. The message says the bundle is
    version 2, that its request asked for post-quantum sealing, and how to open
    it. The enum is non_exhaustive, so the variant is additive.
  - sealed_consumer (pnm, cnm, vta bootstrap) and provision_client open
    through the helper.

- **dids**: Advertise the hybrid post-quantum DIDComm profile on the VTA's own DID ([#3311](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3311))

The VTA's own DID now advertises `didcomm/v2;env=pq-hybrid` (keeping
  `didcomm/v2`) exactly when it is safe: `[crypto] pq_hybrid_didcomm` is on,
  the document lists an ML-KEM-1024 key in keyAgreement, and the VTA holds
  every such key's secret. It is managed on every `vta/dids/keys/add` and
  `vta/dids/update` entry of the own key-role identity and never added to a
  DID whose DIDComm someone else receives. Nothing is republished
  automatically: an identity already carrying an ML-KEM key gains the profile
  at its next update.

  Boot loads the own ML-KEM-1024 key-agreement secrets through key custody
  (`load_own_ml_kem_secrets`, `RecordKey::ml_kem_1024_secret`) and the
  messaging session copies them as optional secrets; a `keys/add` of one to
  the own identity installs it into every holder when it applies. The
  key-role `vta/dids/update` now publishes the plan's own document, as
  `keys/add` does.

  `pq_hybrid_didcomm` defaults to off: a 0.63 mediator reads a forwarded
  envelope's header before storing it for a local recipient and rejects
  `ECDH-1PU+MLKEM1024+A256KW` (its didcomm 0.17.2 knows only the 768
  authcrypt alg). Turn it on once the VTA's mediator is 0.64 or later.

- **keys**: ML-KEM-1024 key-agreement keys ([#3265](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3265))

* feat(keys)!: ML-KEM-1024 key-agreement keys

  Add KeyType::MlKem1024 (FIPS 203), derived from the full 64-byte HMAC-SHA512
  output under `ml-kem-1024-key-derivation`. An ML-KEM key only agrees keys:
  the messaging role admits it beside X25519, a second (non-`ka`) template
  key-agreement slot may name it, and it never signs.

  Pin the Trust Task versions over keys/_shared/0.4 (keys list/0.5,
  create/0.4, import/0.5, show/0.4, set-exportability/0.4, export-secret/0.4;
  vta/dids create/1.4, keys/list/1.2, keys/add/1.4, update/1.3,
  keys/rotate/1.3, upgrade/1.3; vta/did-templates 3.4). Earlier versions
  leave such a key out, answer it absent or refuse it. The SDK client asks
  the newest version first and falls back. Add `didcomm_service_post_quantum`
  for the `didcomm/v2;env=pq-hybrid` accept profile, and `--key-type
  mlkem1024` to the CLIs.

  affinidi-tdk-rs is patched to a git rev until its ML-KEM-1024 release.

- **vta-sdk**: Make the vti-specs spec families optional features ([#3296](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3296))

A consumer of any part of vta-sdk compiled all six generated vti-specs
  crates. Those are the largest units in the graph (rustc peaks at about
  8.5 GB on vti-specs-vtc, 6.5 GB on vti-specs-core, 6 GB on vti-specs-vta),
  and trust-registry's CI ran out of memory on 16 GB runners because of it.



### Changed

- **vta-sdk**: Read HTTP-dates with affinidi-time 0.1.2 ([#3294](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3294))

* refactor(vta-sdk): read HTTP-dates with affinidi-time 0.1.2



### Fixed

- **sealed-transfer**: Never default a missing suite to v1; say what a v2 bundle is ([#3324](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3324))

Follow-ups to the security review of #3322.

  - Document on RequestedSuite, open_requested_bundle,
    SignedEphemeralRequest::requested_suite and in the sealed-bootstrap
    design note what to do when no suite was persisted beside the seed:
    never default to V1, which reopens the downgrade. The suite may be
    recovered only from the signed request, after its proof verifies, its
    holder is the seed's did:key and any kemKey equals the seed's X-Wing
    key; otherwise the open is refused.
  - open_bundle_by_version with no X-Wing secret now refuses a v2 bundle
    as PostQuantumBundle, as the v1 opener does, instead of
    UnsupportedVersion(2). Both are refusals; nothing fails open.
  - The PostQuantumBundle message now says the bundle is sealed with the
    post-quantum suite (version 2), not that the request asked for it:
    that was wrong for published-key recipients, which made no request,
    and for a consumer that asked for v1.
  - Pin that an unknown persisted suite name ("v3") fails to deserialise,
    so no fallback to V1 is added later.

- **vta-sdk,vta-signing**: ML-DSA did:keys use the #vm verification method (did-key-spec#78) ([#3315](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3315))

w3c-ccg/did-key-spec#78 gives an ML-DSA (and SLH-DSA) did:key the
  base64url header and the fixed #vm verification method. The TDK
  releases that implement it (affinidi-encoding 0.2.4, affinidi-did-common
  0.6.5, affinidi-data-integrity 0.11.1, didwebvh-rs 0.10.2) refuse a
  base58btc ML-DSA did:key, so:

  - vta-signing PublicKey::to_did_key writes ML-DSA in base64url; new
    to_did_key_vm and did_key_vm name the method (#vm for u, #<key id>
    otherwise); did_key_methods uses them.
  - vta-sdk did_key_to_vm and JwsKey::did_key follow the same rule.
    JwsKey::from_did_key reads an ML-DSA key in base64url, and still in
    base58btc, which is how a VTA stores the keys it minted.
  - check_did_key_method accepts the fragment did:key fixes for the key
    type (the legacy #<key id> of a PQ key included) and nothing else.

- **vta-sdk**: Own keys by role: sealed transfer on the operational key, every attestation key listed (VTI-VTA-009, VTI-KEY-082) ([#3308](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3308))

* fix(vta-sdk)!: own keys by role: sealed transfer on the operational key, every attestation key listed (VTI-VTA-009, VTI-KEY-082)

  A key-role identity's sealed-transfer producer assertion was signed with
  its attestation key: NodeKeyIds::from_document mapped `sealed_transfer`
  to `keyRoles.attestation[0]`. The assertion tells the bundle's one
  recipient which node sealed it and asserts no decision about anyone's
  membership, standing, authority or status, so under VTI-KEY-082 it is
  operational material, and VTI-VTA-009 forbids an attestation key from
  signing anything but attestation artefacts. This reached running VTAs:
  a did:webs VTA's own identity is minted with key roles, and its role keys
  carry no custodian record, so no key-use gate noticed.

  - vta-sdk `node_keys`: a key-role document maps `sealed_transfer` to its
    `operational` key (the authentication key), lists every
    `keyRoles.attestation` key in document order in the new
    `NodeKeyIds::attestation` (the ML-DSA-44 sibling included; VTI-KEY-080,
    VTI-KEY-103), and refuses, with the new `NodeKeyError::NoOperationalKey`,
    a key-role document whose only authentication candidate is an
    attestation key, rather than authenticating and sealing with it
    (VTI-KEY-081). Both types are `#[non_exhaustive]`.
  - vta-key-roles: `KeyUse::OperationalMaterial { did }`, served only by
    `did`'s own `operational` key; attestation, update and messaging keys
    are refused it.
  - vta-service: `SelfKeys` gains `attestation` (every attestation key) and
    `is_attestation`; `is_own_record` covers them. The producer-assertion
    signer goes through the new `key_custody::require_own_operational_key`
    before its key is loaded: a key the own document binds to
    `attestation` is refused whether or not a custodian record binds it,
    and a bound key is held to `KeyUse::OperationalMaterial`. Refusals are
    audited as `key.role_use_refused` with `security_alert`.
  - vtc-service: a key-role VTC bundle's ids mirror the document the same
    way.



## [0.110.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.109.0...vta-sdk-v0.110.0) — 2026-12-14


### Added

- **key-roles**: Vta/dids/keys/revoke for compromise, never blocked (VTI-KEY-123, VTI-KEY-126, VTI-KEY-182) ([#3279](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3279))

* feat(key-roles)!: vta/dids/keys/revoke for compromise, never blocked (VTI-KEY-123, VTI-KEY-126, VTI-KEY-182)

  Serve vta/dids/keys/revoke/1.1 and 1.2 at level 2: one did:webvh entry
  through the shared append for ChangePurpose::CompromiseRevocation. The
  method stays in verificationMethod with revoked set to compromisedSince
  (VTI-KEY-121, VTI-KEY-126); a compromisedSince after issuedAt is
  compromiseTimeInFuture. The key is out of force from the approved
  apply's mark, and mark_pending_retirements skips refuse_late_abort for
  a compromise revocation (#3275 review N3/L4). A rotation the key is on
  is aborted in the activating batch; a staged successor of a revoked
  predecessor leaves the document in the same change and never activates
  (VTI-KEY-182, CONVENTIONS §6.4). An emergency replacement is minted at a
  fresh path when asked or when the role would have no key in use (§9.3).
  update with scope key moves the authority to its committed successor
  and revokes the exposed routine keys, or is noSoundSuccessor; scope
  boundary below level 3 is assuranceLevelMismatch (§9.4). The VTA's own
  identity is refused as keys/rotate and keys/retire refuse it. followUp
  is not reported (as vta/dids/upgrade); the preview warns
  attestationReissuanceRequired.



### Changed

- Affinidi-did-webs 0.17; drop chrono from vta-sdk and vti-common ([#3282](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3282))

* refactor!: affinidi-did-webs 0.17; drop chrono from vta-sdk and vti-common

  Moves the did:webs stack to affinidi-did-webs 0.17 (affinidi-keri 0.11,
  did-scid 0.8, affinidi-did-resolver-cache-sdk 0.11.1) and affinidi-vc 0.4,
  and removes chrono from vta-sdk and vti-common, so a consumer of those two
  (webvh-service, trust-registry) no longer needs the RUSTSEC-2026-0543 ignore
  on VTI's account. Time is std `SystemTime` / `Duration` and the first-party
  `affinidi-time` crate.

  affinidi-tdk stays at 0.55: 0.56 changes only the optional did-webs / did-scid
  dependencies VTI does not enable, and test-mediator 0.62 (a dev-dependency)
  needs ^0.55, so 0.56 would put two affinidi-tdk copies in the graph. VTI takes
  did-webs 0.17 directly; every crate above resolves to one copy, with no new
  cargo-deny skip. deploy/nitro/enclave-proxy moves with it.

  Wire formats are unchanged:
  - Trust Task `issuedAt` / `expiresAt` and every `_secs` stamp keep whole
    seconds with `Z`; serde timestamps keep chrono's form (`Z`, 0/3/6/9
    fractional digits).
  - Audit chain digests, checkpoint signatures, audit storage keys and the
    audit-log `recordedAt` keep chrono's `to_rfc3339` form (`+00:00`), so
    existing chains and checkpoints verify unchanged.
  - Response bodies built with `json!` (chunked backup and HCP transfer,
    room blob targets, website uploads, the MCP bridge's `retryAfter`) write
    RFC 3339, never `SystemTime`'s own serde form.
  - Expiry, freshness and window checks compare instants and refuse on
    overflow (fail closed): card and statement windows, auth retry windows,
    provisioning credential and request validity, the acceptance window,
    presigned-URL reuse, idempotency grace.

  Behaviour changes:
  - Timestamps are parsed as strict RFC 3339: chrono's lenient forms (a space
    for `T`) are refused. An HTTP-date `Retry-After` is read by a std parser
    (IMF-fixdate and `+hhmm` offsets; RFC 850 and asctime forms are refused).
  - A timestamp past year 9999 cannot be written: where a request states one,
    it is refused (`BadIssuedAt`, `Validation`) instead of formatted as
    `+10000-…`.
  - `VtaError::Unavailable` / `RateLimited` and `TaskConsentError::Expired`
    display their instant as RFC 3339 instead of chrono's `… UTC` form.
  - provision/integration refuses a `vcValiditySeconds` that is not positive
    rather than issuing an already-expired credential, and the VTA's
    `--vc-validity-hours` refuses one that is not positive and finite.

  Breaking API changes (vta-sdk, vti-common and the crates on them):
  - Every `chrono::DateTime<Utc>` in a public type, field or signature is
    `std::time::SystemTime`; every `chrono::Duration` is `std::time::Duration`.
    This includes the SDK's wire and client types, `VtaError::Unavailable` /
    `RateLimited` (`retry_after`), `TaskConsentError::Expired`,
    `vetting::card::{MAX_CARD_VALIDITY, CLOCK_SKEW}`,
    `vetting::max_statement_age` / `parse_iso8601_duration`,
    `provision_integration::{DEFAULT_VALIDITY, VtaAuthorizationParams::with_validity}`,
    `ProvisionRequestBuilder::validity`, `BootstrapRequest::sign`,
    `verify_template_bootstrap`, vti-common's `trust_task::ACCEPTANCE_WINDOW`,
    `AcceptanceWindow { max_age, clock_skew, expiry_horizon }`,
    `acceptance::retain_until`, `IdempotencyStore::claim_retained`'s grace,
    `blob_store` presigned requests, the telemetry filter and the backup
    bundle records.
  - `vta_sdk::tt_time`: `to_chrono`, `to_naive_date` and `to_rfc3339_date` are
    gone; `to_timestamp` / `stamp` take `impl Into<SystemTime>`; new
    `rfc3339_secs`, `stamp_secs`, `now_rfc3339_secs`, `rfc3339_offset`,
    `now_rfc3339_offset`, `truncate_to_seconds` and `parse_http_date`.
  - `vti_common::backup_transfer::sweeper::RETENTION_DURATION_HOURS` is `u64`.
  - vta-sdk's `vetting` feature still pulls chrono through dtg-credentials 0.18,
    whose API is chrono's; it is used only at that boundary. vti-common's
    `policy` (regorus) and `blob-s3` / `blob-gcs` (object_store) features pull it
    through those crates.
  - vta-audit, vti-trust-task-server, vti-oob-server, vta-test-support and
    vta-webvh drop chrono too. The other crates keep it internally and convert
    at the SDK boundary.



### Fixed

- **vta-sdk**: A DIDComm session stops reading before it drops its socket ([#3277](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3277))


## [0.109.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.108.0...vta-sdk-v0.109.0) — 2026-12-13


### Added

- **acl**: Keep a revocation record and refuse to re-enrol a revoked subject ([#3263](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3263))

Revoking an ACL entry used to delete the row and nothing else, so the same
  DID could be enrolled again by any path that writes an entry. That is how
  #3248 happened: `pnm bootstrap open --out` reused a revoked key as the
  hand-off successor and `exercise_handoff` re-enrolled it.

  Revocation now writes a durable record (VTI-ACL-083 - VTI-ACL-089, spec
  trustoverip/dtgwg-vti-spec#186) under `acl-revoked:<DID>` in the ACL
  keyspace, in the same batch that removes the entry:

  - Scope: the contexts the revoked entry reached (act scope joined with
    approve scope; `all` when either is unrestricted, or when a non-admin
    entry names no context). Overlap is segment-aware in both directions. A
    second revocation widens the record.
  - Refusal: create, move (rotation, hand-off successor) and a widening update
    whose reach overlaps the record are refused with `AppError::SubjectRevoked`
    (403, REST `error: subjectRevoked`), audited as `refused`. A subject with a
    live entry is still a conflict. An unreadable record refuses (fail closed).
  - Only revocation writes a record: rollover, rotation, expiry, context
    deletion and an undo of one's own write do not.
  - Lift: offline `vta acl lift-revocation <did> --reason ...`, sealed like
    the other writes, audited before it commits, and writing no entry.
    `vta acl revoked` lists records. The offline delete writes the record too
    and its undo restores both.
  - Wire: the pinned acl/grant 0.3, acl/update 0.3 and acl/swap-key 0.1 answer
    `permissionDenied` with `details.reason: "subjectRevoked"`. The SDK reads
    that, the REST body, and a future `<slug>:subjectRevoked` code as
    `VtaError::SubjectRevoked`, with a suggested fix.

  Behaviour change for operators: after `acl delete` / `acl/revoke`, granting
  the same DID again in the same scope is refused until the record is lifted.
  `AppError` and `VtaError` are `#[non_exhaustive]`, so the new variants are
  additive.

  Blocked on the Trust Tasks release of trustoverip/dtgwg-trust-tasks-tf#1554:
  pinning acl/grant 0.4, acl/update 0.4, acl/swap-key 0.2 (declared
  `subjectRevoked` codes) and acl/lift-revocation 0.1 (the online lift).

- **hcp**: Serve management-client and fetch-request 0.2 for 4,096-character DIDs ([#3261](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3261))

Pins hcp/management-client/{get,set,removal-notice}/0.2 and
  hcp/grants/fetch-request/0.2 (trust-tasks-tf #1543, under #1541). Each is
  its 0.1 with every DID (`did`, the key lists, `sitePeerDid`) bounded at
  4,096 characters rather than 2,048, so an ML-DSA-65 or -87 `did:key` can
  be a Management Client key or a site's peer DID. Error codes are unchanged.

  The VTA serves get, set and fetch-request (leg A) at 0.1 and 0.2 through
  the same handlers; the spine checks each request against the version it
  asked. get and set at 0.1 check their answer against 0.1's response schema
  and, if a listed key is longer than 0.1 carries, refuse with taskFailed
  naming 0.2 rather than leave the key out, which would misreport who
  governs. A removal notice is sent at 0.1, which every Management Client
  reads, unless it names a DID only 0.2 carries; both acknowledgements are
  accepted. Leg B of the one-scan start stays at 0.1: its payload carries no
  DID and every site serves it.

  `managementClientNotConfigured`'s `details.setWith` now names set/0.2.

  Breaking (vta-sdk, vta-hcp): the SDK's management-client and
  fetch-request methods return the 0.2 generated types, and vta-hcp's
  `wire::management_client_{get,set}` re-exports move to 0.2. The SDK asks
  0.2 first and asks 0.1 once on unsupportedType from an older VTA.

- **git-ns**: Serve the git-ns/_shared 0.7 versions whose DIDs admit 4,096 characters ([#3260](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3260))

* feat(git-ns)!: serve the git-ns/_shared 0.7 versions whose DIDs admit 4,096 characters

- **auth**: Serve the auth tasks' post-quantum DID versions (trust-tasks-tf #1552) ([#3259](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3259))

* feat(auth)!: serve the auth tasks' post-quantum DID versions (trust-tasks-tf #1552)

  Pins auth/_shared 0.4 and auth/step-up/approver/_shared 0.2 with the task
  versions that raise subject, identity-DID, principal, sessionKey and audience
  bounds from 2,048 to 4,096 characters, so an ML-DSA-87 did:key (about 3,550
  characters) fits: signing-key enroll 0.3, authorize 0.2, list 0.2;
  authenticate 0.4; oob prove 0.5, redeem 0.4; revoke-session 0.3; step-up
  approver attest, enroll, list, redeem/start, redeem/finish, revoke 0.2 and
  invite 0.3.

  Each new version is served wherever its predecessor is, and the predecessor
  stays served under its own bounds (targeted #[allow(deprecated)]):

  - VTA: authenticate 0.3 and 0.4 on the pre-session door, each payload read
    by its own generated type (AuthenticateRequest); revoke-session 0.2 and 0.3
    on the spine; TASK_* constants, retry_safety, ALL_URIS, REST_ROUTED_URIS,
    the rate-limit bucket and the conformance table.
  - VTC: authenticate 0.3/0.4 (spine and REST sniff), revoke-session 0.2/0.3,
    signing-key enroll/list at both versions (authorize 0.1 or 0.2 accepted in
    an enrolment), and every step-up approver task at both versions. An earlier
    version's request is read under its own schema; its answer is checked
    against its own response schema and refused taskFailed when it cannot carry
    it. Invite 0.3 requires an https:// URL of at most 2,048 characters.
  - SDK: sign_authenticate_doc emits 0.4 (sign_authenticate_doc_v0_3 added);
    auth_light redeems at 0.4 and, on a first 401 or unsupported answer (what a
    VTA before 0.4 gives), once more at 0.3; revoke_sessions sends 0.3 with a
    0.2 fallback. vta-mobile-core builds 0.4 / 0.3 and adds the _v0_3 / _v0_2
    builders.

  oob prove 0.5 and redeem 0.4 are pinned only: their predecessors are not
  served here yet.

- **rooms**: Serve the rooms/* versions admitting post-quantum member DIDs (trust-tasks-tf #1552) ([#3257](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3257))

Pin the rooms/* versions trust-tasks-tf #1552 published, whose DID members
  (member, host, principal, subject, createdBy) admit 4,096 characters rather
  than 2,048, so an ML-DSA-65 or -87 did:key (up to 3,552) can take part:
  keys/act 0.13, browse 0.7, changed 0.2, label 0.2, list 0.4,
  profile/{read,write} 0.2, read 0.4, read-marker/{set,moved} 0.2, watch 0.3;
  owner/group/{create 0.2, add 0.4, remove 0.5, renew 0.3}, owner/revoke 0.2.

  The VTA serves each beside its predecessor, on the same handler, which now
  reads the newest types (the schemas differ only in maxLength). The older
  version keeps its 2,048: the spine's schema check holds its request, and what
  the VTA itself puts in a response is held by trust_tasks::room_did_bound —
  act refuses a resolved principal over 2,048 characters before anything is
  signed, list 0.2/0.3 leave such an entry out, rooms/keys/changed and
  read-marker/moved go at 0.2 only when their DIDs do not fit 0.1, and
  earlierRemovalRefused bounds details.member as the asked version does. The
  group/remove item 8 settle and earlierRemovalRefused extend to remove/0.5,
  add/0.4 and renew/0.3 through the shared handlers.

  vta-sdk asks each new version first and its predecessor of a VTA that does
  not serve it (dispatch_rooms_1552), reading the response as the new type;
  room_list, room_label, room_read_marker_set, room_profile_*, room_group_*,
  room_owner_revoke, room_watch_live and room_browse move, and room_list_v0_4
  and room_act_v0_13 are added. Breaking: those methods now return the new
  versions' generated types, and RoomListOrder is browse/0.7's.

  TASK_* constants, retry_safety, budget, census and conformance rows, the
  policy gate's subject lists and the personal-state lists cover the new
  versions. vtc-service keeps asking its community VTA at the older versions
  (targeted allow(deprecated)): the community's own DID fits them.

- **persona**: Serve the persona versions that admit a post-quantum DID (trust-tasks-tf #1552) ([#3256](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3256))

Pin and serve the persona task versions trust-tasks-tf #1552 published. Each
  extends its predecessor with DID members of up to 4,096 characters rather than
  2,048, so an ML-DSA-65 or -87 did:key fits: binding/get 1.1, binding/set 1.1,
  local/binding/set 1.1, profile/compose 1.2, disclosure/preview 1.1,
  disclosure/history 1.1 and contact/put 1.3.

  The VTA serves each beside its predecessor, on the same handler and class. A
  request asked at the predecessor is parsed with the predecessor's generated
  type first, so it still refuses a DID over 2,048 characters. The handler then
  works on the newer type, and authorizes under the URI the caller asked for.
  The schemas differ only in the request's DID maxLength; the responses are
  unchanged, so an older version is never answered with what its schema cannot
  carry. The predecessors stay pinned and served, with targeted
  allow(deprecated) where their generated modules are named.

  vta-sdk asks each new version first, and its predecessor of a VTA that does
  not serve it (dispatch_newest_or). pnm/cnm compose through profile/compose
  1.2. Breaking: VtaClient::persona_profile_compose takes and returns
  profile/compose 1.2's generated Payload and Response.

  TASK_* constants and ALL_URIS, retry_safety, the Reach table, dispatch rows,
  conformance rows and error_code_census cover the new versions.

- **dids**: Serve vta/dids/{get,resolve}/0.2 for 4,096-character DIDs ([#3255](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3255))

* fix(sdk): resolve post-quantum did:keys through the workspace resolver

  No ML-DSA did:key resolved through any resolver the workspace builds, for
  two reasons:

  - the cache SDK's default `max_did_size_in_bytes` is 1,000, and an ML-DSA
    did:key is 1,804 (ML-DSA-44), 2,678 (-65) or 3,552 (-87) characters, so it
    was refused before parsing;
  - affinidi-did-common 0.6.2's did:key document builder refused the ML-DSA
    codecs ("Unsupported key codec"); 0.6.3 builds the single-key document
    (no keyAgreement).

- **key-roles**: Vta/dids/keys/rotate 1.1 and 1.2 at level 2 (key-roles step 9) ([#3244](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3244))

* feat(key-roles)!: vta/dids/keys/rotate 1.1 and 1.2 at level 2 (key-roles step 9)

  Rotating update (VTI-KEY-124) reveals the committed routine successor in one
  entry. Rotating attestation, operational and messaging (VTI-KEY-120,
  VTI-KEY-122) publishes each successor beside its predecessor; the successor
  keeps the predecessor's algorithm unless another is named (VTI-KEY-184).

  The switch is a key schedule (role_schedule:<key id> in keys), written in the
  batch that activates the plan once the entry is durable. It takes effect at
  activatesAt, never before the cache horizon (publication plus the longer of
  ttl and 24 h, VTI-KEY-134). key_custody::require_key_use enforces it: a staged
  key is used for nothing, and a retiring key signs nothing. keys/list's custody
  projection states staged and retiring.

  Authorization follows CONVENTIONS section 7, and a step-up bound to the plan
  is required.

  A rotation is a routine change, so a revocation for compromise is never
  blocked by it (VTI-KEY-182).

  Level 3, replacing the recovery commitment by the recovery key, and the
  lost-key quorum are refused, never accepted on one approval:
  - assuranceLevelMismatch below level 3;
  - unsupportedKeyType at level 3.

  Auto-retire at overlapUntil (VTI-KEY-125) is left to keys/retire (step 10).

- **signing**: Keys/sign-document 0.5 admits ML-DSA-65 and ML-DSA-87 did:key signers ([#3247](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3247))

Pins and serves https://trusttasks.org/spec/keys/sign-document/0.5
  (trustoverip/dtgwg-trust-tasks-tf#1539). 0.5 extends 0.4 with one change:
  $defs/Did.maxLength (signerDid) goes from 2,048 to 4,096 characters, so an
  ML-DSA-65 or ML-DSA-87 key's own did:key (at most 3,552 characters) may be
  the signer. 0.4 is now superseded; 0.1 - 0.4 stay pinned and served.

  - vti-specs-core pins 0.5 (trust-tasks update; the 0.1 - 0.4 bundles now
    name 0.5 as their superseder).
  - The signerDid bound is per version: operations::keys::SIGNER_DID_MAX_CHARS
    is 4,096 (0.5) and SIGNER_DID_MAX_CHARS_THROUGH_0_4 is 2,048. A request at
    0.1 - 0.4 whose signer DID exceeds that version's bound is still refused
    failedPrecondition before anything is signed.
  - vta_sdk::protocols::key_management::sign_document re-exports 0.5's
    generated Payload and Response; VtaClient::sign_document asks 0.5, then
    0.4, 0.3, 0.2 of a VTA that predates each.
  - TASK_KEYS_SIGN_DOCUMENT_0_5 is in ALL_URIS, classified ReadOnly in
    retry_safety, dispatched by the same handler (its own row), named under
    owner namespaces and keys/_shared/0.3, with a conformance row whose
    signer is an ML-DSA-65 did:key.



### Fixed

- **common**: Admit 4,096-character DIDs (post-quantum did:key) ([#3266](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3266))

* fix(common): admit 4,096-character DIDs (post-quantum did:key)

- **vta-sdk**: Compile the TSP delivery-refused helpers only where a caller is ([#3246](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3246))

tsp_relate_error, is_delivery_refused_body and DELIVERY_REFUSED_CODE were
  gated on `tsp` alone, but their only callers (DIDCommSession's TSP leg and
  the client's TSP connect) also need `session` or `client`. A build with
  `tsp` and neither, which vti-common's `host-session` feature produces,
  failed clippy -D warnings with three dead-code errors. Gate them, and their
  tests, on tsp plus client or session.



## [0.108.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.107.0...vta-sdk-v0.108.0) — 2026-12-12


### Added

- **key-roles**: Vta/dids/upgrade 1.1 and 1.2, a raise from level 1 to level 2, signed once by the level-1 key (KeyUse::RaiseEntry) ([#3238](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3238))

* feat(key-roles)!: vta/dids/upgrade 1.1 and 1.2, a raise from level 1 to level 2, signed once by the level-1 key (KeyUse::RaiseEntry)

  Key-roles plan step 8c-iii; CONVENTIONS section 3.5; VTI-KEY-147, 180.

  vta/dids/upgrade/1.1 and 1.2 (both already pinned) are served over the
  shared key-role log append. A super-admin raises a held single-key
  did:webvh identity to level 2:
  - Every role in the layout is minted pending at preview, with a routine
    Ed25519 successor.
  - previousKeys retire, revoke (revoked = compromisedSince) or keep (the
    single authentication key is bound as the operational key) settles
    the level-1 keys.
  - The previewed document is published after a step-up bound to the
    preview.

  Refused before anything is minted:
  - level 3: unsupportedKeyType, since there is no role-key KEK;
  - a non-raise, or a recovery commitment at level 2:
    assuranceLevelMismatch;
  - methodParameters: methodParameterUnsupported;
  - a layout naming update or authenticator, or omitting operational or
    messaging: notApplicableToRole;
  - an ineligible method: methodNotEligible;
  - a future compromise time: compromiseTimeInFuture.
  Each refusal is audited as did.upgrade.

  The raise's signer is a new KeyUse variant, RaiseEntry, checked in the
  signing chokepoint and never a bypass:
  - check_use refuses it to every role. require_key_use and
    require_bound_key_use refuse it to every key.
  - Only key_custody::require_raise_key_use admits a key to it, and only
    if:
    1. the key is bound to no role;
    2. the head declares level 1;
    3. the key is the head's own update authority (nextKeyHashes, or the
       active update keys);
    4. the key has never been admitted before. A compare-and-set
       raised:<did>\0<key> marker in dids_plans enforces this.
  - Only operations::keys::sign_raise_entry calls it. It derives the key
    through key custody and refuses a handle whose path derives another
    key.
  - Refusals and the admission are audited (key.role_use_refused,
    key.raise_use) and logged with security_alert.
  - The append asks for it explicitly (EntryAuthority::RaiseFromLevelOne).
    After the commit, every handle of the level-1 key is superseded.

  Breaking (vta-service): ApplyArgs gains an authority field,
  key_role_append::apply gains an authority argument, and IdentityHead
  gains active_update_keys. KeyUse is non_exhaustive, so its new variant
  is additive.

  Registered in retry_safety (Keyed), the dispatch table (Destructive),
  conformance and the dids_plans layout (raised family). The design note
  records the as-built design, two divergence candidates (followUp not
  reported; retire without overlap) and the level-1 update path not
  consulting key-role plans.

- **signing**: Keys/sign-document 0.4 signs mldsa44-jcs-2024 and mldsa65-jcs-2024 ([#3236](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3236))

* feat(signing)!: keys/sign-document 0.4 signs mldsa44-jcs-2024 and mldsa65-jcs-2024

  Pin keys/sign-document/0.4 (tt-tf #1538) in vti-specs-core beside 0.1 - 0.3,
  which stay served, and serve it. VTI-KEY-222 asks an attestation artefact to
  carry a proof under every algorithm its signer publishes for attestation, and
  the key-role templates publish ML-DSA-44 attestation keys, so a VTA has to be
  able to make that proof.

  0.4 adds the W3C Quantum-Resistant suites mldsa44-jcs-2024 (ML-DSA-44 over
  SHA-256 hash data) and mldsa65-jcs-2024 (ML-DSA-65, SHA-384), whose
  proofValue is multibase base64url without padding (u), beside 0.3's
  eddsa-jcs-2022 and mldsa87-jcs-2024 (base58btc, z). The key decides the
  suite. The 2,048-character signerDid bound is 0.3's: an ML-DSA-44 did:key
  fits and signs, an ML-DSA-65 one is failedPrecondition before signing. 0.4
  does not extend 0.3, so it has its own dispatch row.

- **key-roles**: Serve vta/dids/keys/add 1.1 and 1.2; keys/list states pending keys and changes ([#3230](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3230))

Step 8c-i of the key-roles plan.

  vta/dids/keys/add/1.1 and 1.2 add a newly minted key to the attestation,
  operational or messaging role of a level-2 key-role identity under did:webvh,
  by one log entry over the 8b append, which also moves the update key to its
  committed successor and commits a fresh one. The key and the successor are
  minted at preview through mint_pending / key_custody::mint_role_key, at an
  algorithm CONVENTIONS 2.2 admits for the role (ML-DSA-44/65/87 or Ed25519 for
  signing roles, X25519 only for messaging; anything else unsupportedKeyType,
  never substituted, VTI-KEY-184). The document is re-rendered with the key
  (vta_key_roles::add::add_key) and the preview names every change the entry
  makes: addKey, rotateUpdateKey, commitUpdateKey (VTI-KEY-180). The apply
  publishes the plan's own document, the one the approver was shown. On
  activation the added key's record (KeyPurpose::DidVerificationMethod) and
  role binding are written beside the successor's.

  Authorization follows CONVENTIONS 7: operational and messaging for a context
  admin or super-admin, attestation for a super-admin only, update and
  authenticator notApplicableToRole; unreachable is notFound. The plan-bound
  step-up is taken for every role. 1.1 cannot name mldsa87 and refuses it.
  Every outcome is audited did.keys.add. Keyed in retry_safety; conformance
  and error-code witnesses added.

  The apply sequence is now shared: key_role_append::claim_and_append, which
  update and keys/add each give only a closure building the EntryChange.

- **vta-sdk**: Accept mldsa65-jcs-2024 and mldsa87-jcs-2024 Data Integrity proofs ([#3228](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3228))

* feat(vta-sdk): accept mldsa65-jcs-2024 and mldsa87-jcs-2024 Data Integrity proofs

  affinidi-data-integrity 0.10.1 (affinidi-tdk-rs #1229) defines
  mldsa65-jcs-2024, mldsa65-rdfc-2024 and mldsa87-jcs-2024. VTI's verifiers
  now accept the two JCS suites, each fixed by the resolved key: a proof whose
  cryptosuite is not one its key's algorithm signs is refused.

  - Dependencies: minimum versions raised to the releases that carry the
    suites (affinidi-crypto 0.5.2, affinidi-data-integrity 0.10.1,
    affinidi-secrets-resolver 0.7.2, affinidi-did-common 0.6.2,
    affinidi-messaging-didcomm 0.17.2, affinidi-messaging-sdk 0.54.5), so a
    lock-free resolve cannot pick one without them. Root and enclave-proxy
    lockfiles updated (affinidi-rdf-encoding 0.1.13, affinidi-encoding 0.2.1).
    affinidi-did-common gains its ml-dsa feature.
  - vta_sdk::data_integrity_suites: mldsa65-jcs-2024 and mldsa87-jcs-2024
    join the accepted set. The RDFC suites, mldsa65-rdfc-2024 included, stay
    outside it: their signature covers the RDF dataset, not the JSON every VTI
    policy reads.
  - Proof sets (VTI-KEY-102, VTI-KEY-013): a proof in a suite outside the
    accepted set (unimplemented, RDFC or retired) is set aside rather than
    evaluated, so a retired algorithm no longer vetoes a hybrid artefact its
    other proofs establish. VTI-KEY-222 demands a proof only under suites
    accepted now: a retired suite is no longer demanded, and ML-DSA-65 and
    ML-DSA-87 attestation keys now are.
  - vm_resolver: an RFC 9964 AKP publicKeyJwk resolves to its ML-DSA parameter
    set (length-checked, priv refused), as a Multikey does.
  - vti-vtn: the local list gains both suites. KeyResolver gains a provided
    resolve_typed, which LocalDidKeyResolver and VmKeyResolver implement, so
    the key's algorithm fixes the suite there too.
  - vti-rooms-wasm: the local list gains both suites, and a proof naming a
    suite an Ed25519 key does not sign is refused by name.
  - vta-service: a rotated ML-DSA-87 own-DID key is loaded into the live
    resolver like the other ML-DSA sets (from #3218).

  vta-signing keeps its own mldsa87-jcs-2024 (the workspace rule puts signing
  there, with no TDK dependency); a test shows it and affinidi-data-integrity
  reproduce the TDK reference vector byte for byte and verify each other's
  proofs. W3C Quantum-Resistant Cryptosuites v1.0 vectors are vendored with
  provenance under vta-sdk/tests/fixtures/.

- **vta**: The key-role log append and vta/dids/update/1.1 and 1.2 ([#3227](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3227))

* feat(vta): the key-role log append and vta/dids/update/1.1 and 1.2

  Key-roles plan, step 8b. Every did:webvh entry of a key-role identity
  reveals the update key the head committed, is signed by it, and commits a
  fresh routine successor (VTI-KEY-116, VTI-KEY-124). The shared step is
  operations::did_webvh::key_role_append; vta/dids/update is the first task
  over it (keys/add and upgrade follow in 8c).

  The committed key is found among the identity's own update custodian
  records by hash, never by a caller-named path or key id. The successor is
  minted pending at preview through key_custody::mint_role_key and held in a
  plan whose subject is the identity. The entry is signed at apply, after the
  plan-bound step-up is approved (VTI-KEY-180), through the signing
  chokepoint: sign_payload_bytes takes the KeyUse it checks, and
  sign_history_entry passes KeyUse::HistoryEntry so only an update key bound
  to that identity signs (VTI-KEY-113), audited before the signature leaves
  (VTI-VTA-006). Log proofs and update keys stay Ed25519 / eddsa-jcs-2022.

- **vta**: List a key-role identity's keys (vta/dids/keys/list/1.1) ([#3226](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3226))

* feat(vta): list a key-role identity's keys (vta/dids/keys/list/1.1)

  Key-roles plan, step 8a (CONVENTIONS §7, §8, §11; VTI-KEY-093,
  VTI-KEY-171, VTI-KEY-199).

  vta/dids/keys/list/1.1 answers a key-role identity's keys role by role,
  read from its verified did:webvh log:

  - vta_key_roles::listing is the public projection: each role's keys from
    keyRoles, never guessed (a level-1 head is vta/dids:notKeyRoleIdentity,
    worded as the raise-or-recreate instruction of CONVENTIONS §3.1), active
    keys in document order, retired ones only with includeEnded, and a
    revoked method the document still lists always. The update role is the
    head's update keys in force (active) and its nextKeyHashes (committed,
    no public half), with recoveryCommitted stated truthfully: false at
    level 2. No pending, staged or retiring key, no custody, no label.
  - The level is the one a verifier establishes over the log
    (establish_levels, VTI-KEY-199), not the declaration.
  - An absent and an unreachable identity are both vta/dids:notFound; an
    identity under an ineligible method is vta/dids:methodNotEligible with
    details.missing; the monitor role is refused the cell
    (permissionDenied), a narrowing CONVENTIONS §7 permits.
  - A context admin or super-admin gets the custody projection: each key's
    custodian record and key record (keyId, origin, export policy,
    inBackups, protection no stronger than the VTA can show).
  - Every refusal is audited as did.keys.list.

  Only 1.1 is served: no client sent 1.0, whose KeyType cannot name
  mldsa87 (plan decision 8). includeHistory answers an empty rotations
  list, and no pending key is listed, because no served task yet records a
  rotation or previews a change to an existing identity.

  The plan splits step 8: 8b is the key-role log append and
  vta/dids/update, 8c keys/add and upgrade over it.

- **keys**: ML-DSA-87 keys, keys/* over keys/_shared/0.3 and keys/sign-document/0.3 with mldsa87-jcs-2024 ([#3223](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3223))

Pin the Trust Task versions tt-tf #1531 published for ML-DSA-87 and the
  mldsa87-jcs-2024 suite, beside the versions they supersede, and serve them:

  - keys/{create,show,set-exportability,export-secret,sign,sign-jws,
    sign-document}/0.3, keys/{import,list}/0.4
  - vta/dids/create/1.3, and vta/did-templates/{create,get,list,update}/3.3
  - vta/dids/keys/*, recover, update and upgrade at their new versions are
    pinned but not served: no version of them has a handler yet.

  A version that cannot name mldsa87 never answers with it:

  - keys/list < 0.4 leaves an mldsa87 key out.
  - keys/show < 0.3 answers it absent.
  - keys/export-secret and keys/set-exportability < 0.3 refuse it as not found
    before acting.
  - keys/sign-jws and keys/sign-document < 0.3 refuse it keyTypeUnsupported.
  - vta/dids/create/1.2 refuses an mldsa87 layout with unsupportedKeyType.
  - vta/did-templates < 3.3 neither accepts nor returns a template naming
    mldsa87.

- **did-templates**: Key-role templates bind an ML-DSA-44 attestation key beside Ed25519 (VTI-KEY-223) ([#3221](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3221))

The built-in vtc-, vtn- and vta-key-roles templates list ed25519 then mldsa44
  for attestation, so an identity created from them publishes a post-quantum
  attestation key from its first version, signing as a proof set of
  eddsa-jcs-2022 and mldsa44-jcs-2024.

  ML-DSA-44 because its Data Integrity cryptosuites are the ones defined, and
  VTI makes and verifies mldsa44-jcs-2024 itself (VTI-KEY-223's MUST NOT). The
  Ed25519 key stays first: a node signs with keyRoles.attestation[0]. No other
  role gains a post-quantum key: messaging is X25519 only, update is the
  method's (did:webvh: Ed25519), and operational has no SHOULD. persona-key-roles
  has no attestation role and is unchanged.

- **signing**: Sign and verify with ML-DSA; keys/sign and keys/sign-jws accept ML-DSA-44/65 keys ([#3220](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3220))

vta-signing gains ML-DSA (FIPS 204) for all three parameter sets:
  Algorithm::MlDsa44/65/87 (JOSE names ML-DSA-44/65/87, RFC 9964),
  PublicKey::MlDsa44/65/87 (length-checked, multicodec 0x1210/0x1211/0x1212),
  and SigningSecret::ml_dsa_from_seed, holding the 32-byte FIPS 204 seed in
  zeroizing memory and expanding it per signature. Signatures are pure
  ML-DSA, empty context, deterministic, as RFC 9964 specifies for a JWS.
  JWS prepare/finish/verify take the alg from the key; verify_jws refuses a
  header naming another parameter set or family before any signature work.
  Over RustCrypto ml-dsa 0.1.1, the version the TDK already resolves, with
  default features off (no RNG, no PKCS#8).

  The signing oracle signs with ML-DSA-44 and ML-DSA-65 keys the VTA derives:
  SignAlgorithm gains MlDsa44/MlDsa65 (wire "ML-DSA-44"/"ML-DSA-65", the
  values the pinned keys/sign 0.1/0.2 and keys/sign-jws schemas list), with
  SignAlgorithm::for_key_type as the one key-to-algorithm rule used by
  sign_payload_recorded's three origin checks and protocol_signing_key.
  RecordKey::sign_message signs from the same domain-separated seed the
  record's published key is derived from (one label table in derivation.rs),
  so the two cannot disagree. The role-key use gate and every other check of
  the chokepoint run unchanged. keys/sign-csr and keys/sign-document still
  refuse an ML-DSA key (keyTypeUnsupported); keys/sign-sshsig stays
  EdDSA/ES256. ML-DSA-87 has no SignAlgorithm or KeyType variant: no pinned
  keys/* schema names it, so the VTA would refuse its own response.

- **vta**: Give DID-hosting node DIDs the wallet sign-in services ([#3219](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3219))

* feat(vta): give DID-hosting node DIDs the wallet sign-in services

  A DID-hosting node whose DID this VTA minted from `did-host-didcomm` or
  `did-host-tsp` lacked `TrustTaskHTTPS` and `SignInPortal`, so wallets refused
  its sign-in links ("This code can't be used", VTI-LNK-102). The node cannot
  fix its own document: the VTA holds the update keys.

- **vta**: Create key-role identities at level 2 (vta/dids/create/1.2, did-templates 3.2) ([#3212](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3212))

* feat(vta)!: create key-role identities at level 2 (vta/dids/create/1.2, did-templates 3.2)

  Key-roles plan step 7, creation at key assurance level 2 (VTI-KEY-110,
  VTI-KEY-116, VTI-KEY-180; CONVENTIONS §4, §6).

  Template schemaVersion 3 is a key-role template: a keyRoles layout, no
  keys, no key member in its document. Built-ins vtc-, vtn-, vta- and
  persona-key-roles. vta/did-templates/*/3.2 is served beside 3.1, and only
  3.2 stores or returns a v3 template.

  vta/dids/create/1.2 previews by minting every key pending in the plan,
  rendering the document from the layout and the role registry, and signing
  the first did:webvh log entry with the new update key, committing its
  successor. The entry is held as the plan's prepared artefact, so the
  approval binds the exact DID and document. The apply is held for the
  plan-bound step-up, then claims the plan, publishes first, and only then
  commits the DID record, log, update-key handles and key activation, and
  audits did.create (R2.1). An apply that dies after publishing is resumed
  by the same request once its lease has passed. Level 3 is refused
  unsupportedKeyType. vta/dids/upgrade/1.1 is left to a follow-up.

- **cli**: Reprovision sends a no-key admin grant to recipients that can take it up ([#3204](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3204))

* feat(cli)!: reprovision enrols the recipient's own key as a provisional admin

  `pnm contexts reprovision` / `vta contexts reprovision` now default to the
  recipient's own bootstrap-request key (`client_did`) as the context's admin,
  and the sealed bundle carries no admin private key (VTI-CLT-001/002). The
  entry acts in exactly the context, expires after 24h or `--admin-expires`
  (VTI-CLT-014), and is marked as a hand-off (VTI-ACL-054). The payload is
  the new additive variant `SealedPayloadV1::ContextAdminGrant`.

  `pnm bootstrap open --out` takes the grant up. It signs in with the request
  key and rolls the entry over to a long-term key minted there (VTI-CLT-017,
  VTI-ACL-055..057), as the TEE hand-over already does. It does not use
  `acl/swap-key`, which would keep the provisional expiry (VTI-CLT-029).
  An interrupted run resumes (VTI-CLT-033..035). A grant that is never taken
  up lapses.

  The earlier sources remain behind flags: `--mint-admin-key` (mint
  locally and seal the secret, #3200) and `--admin-key [<id>]` (export a key
  the VTA holds, #3198's picker when no id is given).

  A reprovision can revoke the admin entries that earlier reprovisions of the
  context created. A candidate is labelled `admin-reprovision` and acts in
  exactly this context, read through the act scope. Never revoked: the
  caller, any other admin, and any other label. On a terminal it asks
  (default: revoke). `--revoke-previous` / `--keep-previous` decide without
  asking. With no terminal and no flag, the entries are kept and the
  command prints the `acl delete` for each.

- **sdk**: Key assurance levels, for verifiers (VTI-KEY-191, VTI-KEY-197 - VTI-KEY-201) ([#3194](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3194))

Key-roles plan step 2. A new vta_sdk::key_assurance module:

  - KeyAssuranceLevel (non_exhaustive, ordered) and a strict read of the
    keyAssurance declaration (VTI-KEY-197); absent means level 1.
  - establish_levels: VTI-KEY-199 items 1-4 over a method-neutral History,
    returning the EstablishedLevel typestate with the caps that explain any
    gap between declared and established level. A claim is never trusted.
  - artefact_level: VTI-KEY-201, judging an attestation artefact by the
    versions binding its key (method id and public key), lowest level wins.
  - KeyAssurancePolicy: VTI-KEY-200 minimums per attestation kind,
    operational use and issuer, strictest applicable; default level 1, so
    no decision changes. Takes only established or artefact levels.
  - persona::persona_key_use: VTI-KEY-191, authenticator keys accept
    WebAuthn and never Data Integrity; other keys by relationship.
  - webvh::history (feature key-assurance-webvh): a validated did:webvh log
    as a History, verifying each entry proof itself so that only keys whose
    proofs verify count as authorizing a recovery-commitment change.

  Not yet wired into any verifier or node configuration: a configurable
  minimum nothing enforces would fail open.

- **external**: Credentials/issue 0.4 seals v2 to a published X-Wing key-agreement method ([#3187](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3187))

Implements trustoverip/dtgwg-trust-tasks-tf#1519 (keys/_shared/0.2
  CONVENTIONS §7, external/credentials/issue/0.4), pinned from that PR's
  branch until it merges.

  - vta_sdk::sealed_transfer::xwing_vm parses and emits
    XWingKeyAgreementKey2026 (z + base58btc of the raw 1216-byte key) and
    finds it in a DID document by type, never by #id; a method that fails
    §7.2 is an error, so a sender cannot downgrade to X25519.
  - The X-Wing key is derived from the DID's X25519 key-agreement secret
    (derive_xwing_keypair_for_key_agreement): no new secret is stored or
    delivered.
  - The VTA serves issue/0.4: v2 to a published X-Wing method, else v1;
    noKeyAgreement with neither; responseTooLarge sized for the version
    sealed. 0.3 is still served and still seals v1.
  - The SDK and the VTC send 0.4 and fall back to 0.3 at a VTA without it;
    a consumer publishing an X-Wing key refuses a v1 answer.
  - DID templates gain an opt-in keyAgreement slot with algorithms
    ["xwing"], rendered from the ka slot's secret. No built-in declares it.

- **keys**: The SDK imports over keys/import/0.3; 0.1 and 0.2 deprecated ([#3186](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3186))
- **sealed-transfer**: Trust Tasks carry the post-quantum v2 recipient key ([#3184](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3184))

* feat(sealed-transfer): Trust Tasks carry the post-quantum v2 recipient key

  Pins provision/integration/0.4, vta/attestation/mnemonic-export/1.2,
  keys/import-wrapping-key/0.2, keys/import/0.3 and
  vtc/storage/credentials/recipient/0.2 from trustoverip/dtgwg-trust-tasks-tf#1518's
  branch, and serves the VTA's four:

  - provision/integration/0.4: the holder's VP carries kemKey (derived from its
    seed), the VTA seals v2 to it, and the holder refuses a v1 bundle.
  - vta/attestation/mnemonic-export/1.2: a kemKey is sealed v2 to.
  - keys/import-wrapping-key/0.2: an X-Wing key pair is generated with every
    wrapping key and held like its private half; every opener opens v1 or v2
    by the armor's version, and clients seal v2 when kemKey is present.
  - keys/import/0.3: served without privateKeyJwe; 0.1/0.2 and their JWE
    opener stay until they are unpinned.

- **vta**: Serve rooms/keys/present/0.3 - an earlier leaf end and an audited grantId ([#3176](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3176))


### Fixed

- **key-roles**: Serve keys/add 1.3; send each version only its declared codes; pendingApproval only while awaiting approval ([#3234](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3234))

Follow-up to the review of #3230.

  keys/add reaches two vta/dids family codes that 1.1 and 1.2 do not
  declare: methodNotEligible, for a held identity under a method with no
  key-role profile such as did:key, and assuranceLevelMismatch, for a
  level-3 identity. This VTA has no role-key KEK, so it could add only a
  derived key, which is a lower level. CONVENTIONS section 17 requires a
  task to declare every family code it sends.

  - vta/dids/keys/add/1.3 (tt-tf #1538) declares both codes (conformance
    items 1 and 4). It is pinned in vti-specs-vta, with 1.1 and 1.2 kept
    pinned, and is served by the same handler, with rows in retry_safety
    (Keyed), the dispatch table and conformance. The spec pin census
    covers it. The registry marks 1.1 and 1.2 superseded by 1.3, which
    changed both bundles in place.
  - A 1.1 or 1.2 caller is sent the code its version declares for the
    same refusal (key_roles_add::as_declared):
    - methodNotEligible becomes notKeyRoleIdentity. Such an identity was
      not, and cannot be, created with key roles.
    - assuranceLevelMismatch becomes unsupportedKeyType, which these
      versions declare for a key that cannot be minted for the role's
      custody. That is this VTA's position at level 3, and it is the code
      create sends for a level-3 request.
    No version now emits an undeclared code, so no Appendix F row is
    needed. The audit row records the code that was sent.
  - Witness tests for both codes on 1.3 and the mapped codes on 1.1 and
    1.2. The level-3 identity is made through the log append itself, so
    the chain verifies.
  - The KeyRoleAddError::Refused doc comment said the code was one that
    vta/dids/keys/add declares, which was false for 1.1 and 1.2. It is
    corrected.
  - keys/list: rotations lists a plan as pendingApproval only while it is
    Pending with its bound step-up unanswered. An approved or in-flight
    plan fits none of KeyChangeState's states: it is not awaiting
    approval, and nothing of it is published, so it is not staged. It is
    left out of rotations until its entry is published, and its keys stay
    listed pending under its rotationId. Tested and documented in the
    design note.

- **vta-service**: Keys/rename refuses DID-bound keys with keys:invalidArgument ([#3225](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3225))

trustoverip/dtgwg-trust-tasks-tf#1528 changed keys/rename/0.2 in place: it
  now declares keys:invalidArgument and adds consumer item 3a, which refuses
  with it (a) a keyId naming a key bound to a DID document the custodian
  maintains, (b) a newKeyId that is a DID URL, and (c) a DID-URL keyId sent
  with keyOwner (CONVENTIONS 6.3 item 3). #3207 already refused (a) and (b),
  but answered malformedRequest because 0.2 did not declare the code.

  - Re-pin keys/rename/0.2 in vti-specs-core (trust-tasks update): the
    published bundle's only change is the added errorCodes entry. No other
    pinned task moved.
  - operations::keys::rename_key_typed returns KeyRenameError, keeping the
    item 3a refusals typed; rename_key keeps its signature and maps them to a
    validation error. A DID-URL newKeyId is now refused before the key is
    looked up; the DID-document check still runs after the caller-scope
    lookup, so an unreachable key stays keys:notFound. permissionDenied
    (not an administrator) still comes first.
  - The keys/rename handler answers keys:invalidArgument on 0.2 for (a) and
    (b); (c) was already refused with it by key_names::resolve. 0.1 declares
    no such code and keeps malformedRequest.
  - did:key identity and admin-credential keys are still renamed; the
    key.rename denied audit row is unchanged.
  - The SDK already maps keys:invalidArgument to VtaError::Rejected with the
    code (now pinned by a test), and pnm prints the refusal's fix beside it.
  - key-custody.md describes the wire code and the order.

- **vtc-service**: Honour [messaging] setup_acl and open the VTC's own mediator account ([#3196](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3196))

* fix(vtc-service): honour [messaging] setup_acl and open the VTC's own mediator account

  The VTC parsed `[messaging] setup_acl` but never read it, so it never
  opened its own account on its mediator. On a mediator whose
  `global_acl_default` keeps new accounts closed, messages forwarded to the
  VTC were refused and its DIDComm requests timed out. The VTA, pnm and cnm
  all open their own account; the VTC was the one component that did not.

  With `setup_acl = true` the VTC now calls
  `vta_sdk::acl_setup::set_client_acl_on_connection` once its mediator
  session is up, as the VTA does: fire-and-forget, a failure is logged and
  startup continues. The mediator keys the ACL on the DID, not on a
  transport, so the one update covers TSP delivery too. The default stays
  `false`.

- **vta-cli-common**: Page keys/list by the cursor, never past 100 ([#3183](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3183))

`pnm contexts reprovision` (choosing an admin key) and
  `pnm keys secrets --context` refused before sending anything:
  `keys/list/0.3 ... 10000 is greater than the maximum of 100`. Both asked one
  page of 10000 keys. The specification caps a page at 100, and the client
  checks every request against the pinned schema before sending it, so neither
  path ever reached the VTA.

  - vta-sdk: `VtaClient::list_all_keys(status, context_id)` reads every page by
    the cursor at `KEYS_LIST_MAX_LIMIT` (100, held to the pinned schema's
    `limit.maximum` by a test). It is bounded at 1000 pages and refuses a
    listing that does not end, rather than returning part of it, as
    `list_dids` does.
  - vta-cli-common: both callers use it.
  - Four hand-rolled cursor loops now call it too: `fetch_context_secrets` and
    pnm's messaging console (`context_dids`, `export_did_keys`).
  - `list_keys_limit_census` (vta-sdk/tests) reads every `list_keys(` /
    `list_keys_of(` call in the workspace and fails on a literal page size
    above the maximum. Checked against the old code: it names
    `vta-cli-common/src/commands/keys.rs:863: limit 10000`.

  A workspace sweep found no other sender over a pinned list task's maximum:
  `vta/collection/list` 200 of 200, `vta/memory/list` 500 of 1000, `audit/list`
  200 of 1000, `registry/record/query` 200 of 200, `voting/board/read` 1000 of
  1000, `did-management/did/list` 1000 of 1000. CLI `--limit` defaults are 50.

- **pnm**: Report setup's acceptance check by what the VTA said, not as "could not reach" ([#3182](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3182))

`pnm setup` authenticates as the phase-1 temp DID to find out whether the
  VTA already accepts it. Two failures were both reported as "Could not reach
  <vta> ... tsp transport error" with the raw error appended:

  - A VTA that answered and refused the temp DID. The rotation's
    `acl/swap-key` refusal (`Forbidden: DID not in ACL`) was flattened into a
    string by `rotate_key_over_client`, so `GrantCheck` could not see that it
    was an authorization refusal. It is now a `SwapKeyFailed` error that keeps
    the `VtaError` as its source (same Display), and pnm finds it through the
    source chain: the expected pre-`import-did` state reads as "does not
    accept ... yet".

  - A mediator refusing the TSP relationship invite for the VTA
    (`e.p.delivery.refused`, HTTP 403). The mediator refuses every
    recipient-side reason identically and whoever the sender is — it does not
    depend on the VTA's ACL: a fresh, ungranted did:key relates to a running
    VTA without error. It means the VTA is not reachable through the mediator
    its DID document names yet, which is where a new stack is when PNM is set
    up before the VTA is up on its mediator. The SDK now classifies that
    response as a new `VtaError::DeliveryRefused { recipient, detail }`
    (VtaError is `#[non_exhaustive]`) at every TSP relate site, and pnm prints
    a calm expected-state message with the `vta import-did` command instead
    of the raw mediator body.

  The full error, and the mediator's response, are logged at debug, so
  `--verbose` still shows them. The stored-session summary now prints before
  "Checking whether ...", so the result follows the line announcing the check.



### Security

- **vta-sdk**: Key records carry the purpose the VTA minted them for (VTI-KEY-021) ([#3205](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3205))

A KeyRecord said how a key was made and where it lives, never what it is
  for, so the VTA could not tell a DID's verification-method key from a
  free-standing admin credential ([#3198](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3198)). VTI-KEY-021: "A key authorized for
  one purpose MUST NOT be used for another."

  KeyRecord gains `purpose: Option<KeyPurpose>` (didVerificationMethod,
  didUpdate, adminCredential, didKeyIdentity, freeStanding), set by the VTA on
  the path that creates the key and never taken from a caller:
  `save_key_record` and `derive_and_store_did_key` / `KeyEngine::did_key` take
  the purpose; keys/create and keys/import write freeStanding; DID mints and
  updates write didVerificationMethod, pre-rotation and next keys didUpdate;
  provision-integration's admin mint writes adminCredential and its
  integration did:key didKeyIdentity; a committed did:webs next key becomes a
  verification method.

  Storage only: the keys/_shared KeyRecord has no such member
  (additionalProperties: false), so wire_record strips it beside
  owner_handle. It survives keys/rename, which a DID URL id does not.

  Records written before this are backfilled at boot from the id the VTA
  stored them under (a DID URL other than a did:key's own is that DID's key:
  keys/create, import and rename refuse such ids); `effective_purpose` reads
  the same inference until then. A did:key:<mb>#<mb> record stays unmarked.

- **vta-service**: A UV key change decision names its device (SEC-4254) ([#3174](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3174))

The digest a UV key change decision approves covered only the new
  enrolment, and spent decision ids are kept per device. Two devices enrolled
  with one hardware UV key could therefore have one decision replace both
  keys: it was spent on the first and still unspent on the second.

  The digest is now SHA-256 over `org.openvtc.uv-key-change/v2|`, the
  changing device's DID, `|`, and the JCS enrolment
  (`vta_sdk::protocols::device_management::uv_key_change_digest_input`). The
  heartbeat sender's DID is what the VTA verifies against, inline and for the
  remote flow.

  The remote key-change prompt quoted the browser's display name, which the
  browser sets itself by heartbeat, as the browser's name. The request's
  `subject` is now the device DID, and the summary labels the name as one the
  browser gave itself, stripped of quotes and control characters.

- **keys**: Free-standing key names are unique per owner (VTI-B084) ([#3173](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3173))

* security(keys)!: free-standing key names are unique per owner (VTI-B084)

  keys/_shared/0.2 CONVENTIONS §6, served as keys/{create,import,show,rename,
  revoke,set-exportability,export-secret,sign,sign-sshsig,sign-jws,sign-csr,
  sign-document}/0.2 and keys/list/0.3 beside the earlier versions.

  - A key created or imported is stored in the authenticated caller's owner
    namespace, so another owner's name no longer refuses it, and
    keys:alreadyExists speaks only of the caller's own names.
  - A bare keyId resolves in the caller's namespace and nowhere else; keyOwner
    names another owner's; a DID URL names its key on its own (keyOwner beside
    it is keys:invalidArgument).
  - On every 0.2 door a key out of reach is answered exactly as an absent one
    (keys:notFound; keys/show answers key: null).
  - An owner's namespace moves with its ACL entry on acl/swap-key and on a
    hand-off rollover.
  - At boot, records written before owner namespaces are attributed to the
    creator the audit log names, else to the VTA (idempotent, marked done).
  - SDK: KeyRef (keyId + optional keyOwner), KeyRecord.owner, the 0.2 / 0.3
    URIs, retry-safety rows, keys:alreadyExists read as Conflict. CLIs: --owner.

  Pins are from the merged specification (trustoverip/dtgwg-trust-tasks-tf#1516).



## [0.107.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.106.0...vta-sdk-v0.107.0) — 2026-12-08


### Added

- **hcp**: Tell the person's Management Client keys of each removal event ([#3138](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3138))

The VTA tells the person's Management Client keys and the target of each removal event (requested, held, resumed, cancelled, applied, lapsed) with hcp/management-client/removal-notice/0.1 (trustoverip/dtgwg-trust-tasks-tf#1512): best effort, a stable noticeId, TSP then DIDComm with the reconnect resend, re-queued by the sweep for 24 hours, settled only by the recipient's acknowledgement.

- **acl**: Per-room end times and a leaf lifetime cap on an entry's room scope ([#3135](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3135))

* feat(acl)!: per-room end times and a leaf lifetime cap on an entry's room scope

  Layer 2 of the data-rooms agent read limits design note ([#3130](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3130)).

  An item of an entry's room list (`ext["org.openvtc.rooms"]` on
  `acl/grant/0.3` and `acl/update/0.3`) may now be an object
  `{ "roomId", "until" }`. From `until` on the room is out of scope, as if
  unlisted (`AclEntry::may_present_in`), which ends `rooms/keys/present`,
  `rooms/keys/act`, `seal` with `signAsPrincipal` and every member task for
  that room with `permissionDenied`. Before it, the leaf `present` mints
  expires no later than `until`.

  An entry may also carry `ext["org.openvtc.presentation-lifetime-secs"]`, a
  cap of 60 s to 4 h on each presentation leaf, so a withdrawal binds an
  issued leaf sooner. The leaf's `validUntil` is the earliest of
  `PRESENTATION_LIFETIME`, the cap and the room's end time, read from the
  stored entry; the `rooms.keys.present` audit detail records them.

  VTI-ACL-053 extends to both: a granter whose own entry ends a room at T
  cannot write a later or absent end for it, and a capped granter cannot
  write a longer or absent cap.

  `acl/show` and `acl/list` render a room as a plain string unless it has
  an end time, and the cap only when set, so entries without them read as
  before. `rooms_from_ext` reads both forms and refuses unknown object
  members; `pnm acl rooms` gains `--until`, `--leaf-lifetime` and
  `--leaf-lifetime-none`, and `pnm acl get` shows rooms and the cap.

- **vta**: Ask for passkey attestation when enrolling a verification method (enroll-challenge 0.2) ([#3106](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3106))

The VTA verifies and records a passkey verification method's attestation
  ([#3075](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3075)), but could not ask for one: enroll-challenge 0.1's response has no
  conveyance member, so the wallet decided alone.

  vta/passkey-vms/enroll-challenge/0.2 (extends 0.1; pinned in vti-specs-vta)
  adds `attestation`, WebAuthn's AttestationConveyancePreference, to the
  response. The VTA states `[webauthn.attestation] passkey_vm` there:
  "direct" by default, "none" or "indirect" by configuration. It is what the
  relying party's own options request, and a preference only:
  finish_enrollment still verifies whatever statement comes back and enrols
  one that is weaker than asked, or none ("allow, record verified").

  0.1 is still served, superseded by 0.2 (a SUPERSEDED_TASKS row counts it
  and names the successor at document level). Its response never carries
  `attestation`: 0.1's schema is closed and its generated Response is
  deny_unknown_fields, so an older wallet would refuse the member. An older
  wallet keeps choosing its own conveyance and still enrols. The REST
  challenge route always carries the member, and the auth portal and
  examples/vta-auth-demo now pass it to navigator.credentials.create instead
  of a hard-coded "none".

- Retire a cryptosuite by configuration (VTI-KEY-013) ([#3099](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3099))


### Fixed

- **rooms**: Name why a host did not answer; a tier the VTA could not read is unavailable ([#3139](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3139))

A community's VTA that could not reach its own VTC refused every member
  removal as `vtc/rooms/community/members/remove:keyHolderRefused`, saying
  only "error sending request for url (...)". Two defects:

  - `vta-service` `outbound::send_rest_to` built its error from
    `reqwest::Error`'s `Display`, which drops the cause in the source chain
    (DNS failure, refused or reset connection, timeout, the guarded resolver
    refusing a non-public address). Nothing logged it, so neither the
    operator nor the VTA's log could say why. The refusal now names the class
    (`vta_sdk::http::describe_send_failure`, read from types the SDK can
    inspect, never peer text) with a correlation id, and the full chain is
    logged under that id.
  - `vtc-service` mapped `rooms/owner/revoke:tierUnknown`, which the
    specification declares retryable and which means the VTA could not read
    the room's tier from its host (this community), to `keyHolderRefused`, so
    the console's hint sent an administrator to the VTC's ACL entry for a
    transport fault. It is now `keyHolderUnavailable`, as `hostUnreachable`
    already is.



### Security

- **vta-service**: The VTA issues credentials with its key held in custody ([#3166](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3166))

Credential issuance (credentials/issue) and the VtaAuthorization
  credential provision-integration issues loaded the VTA's signing key as
  a Secret through get_key_secret_internal, so the private key sat in a
  Secret for the length of the signature. They now sign through
  InternalKeySigner, a Data Integrity Signer from get_key_signer_internal:
  the same record checks (active, never an internal key), the same custody
  door for a derived key and the same key.internal_use row, but the
  private key stays in custody (RecordKey::sign_message, or the key engine
  for an imported key) and only the signature leaves.

  vta-sdk gains issue_vta_authorization_credential_with_signer, taking any
  Data Integrity Signer; issue_vta_authorization_credential delegates to
  it, unchanged for callers.

  The reply and checkpoint signing keys still come from the messaging
  secrets resolver, and the sealed-transfer producer assertion still loads
  a Secret; those are separate changes (post-quantum design note, 5.8.1).

- Close open low findings, slice 2 (SEC-4254) ([#3122](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3122))


## [0.106.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.105.0...vta-sdk-v0.106.0) — 2026-12-06


### Added

- **webauthn**: Verify and record FIDO passkey attestation ([#3075](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3075))

* feat(webauthn)!: verify and record FIDO passkey attestation

  Check attestation statements per WebAuthn L3 section 8 (packed, fido-u2f,
  tpm, android-key, apple; android-safetynet recorded unverified as
  deprecated), verify certificate chains against the FIDO Metadata Service
  (MDS3 BLOB verified to the embedded GlobalSign Root CA - R3) and
  operator-configured roots, and record the result beside each passkey.

  An invalid statement refuses the registration. Missing provenance (no
  trusted root, no metadata, MDS unavailable) registers the passkey and
  records it unverified. MDS compromise statuses record it untrusted and log
  a security alert.

  The VTC and VTA fetch the BLOB in the background through the hardened
  foreign-fetch client, cache it in the passkey keyspace, and fail open.
  Conveyance is configurable per VTC ceremony (admin and step-up default to
  direct, member to none). Results appear in the existing passkey listings.

- **vta-hcp-client**: One-scan site support ([#3030](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3030)) ([#3094](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3094))

Adds the one-scan site flow to vta-hcp-client: a per-run did:peer:2 site identity (vta-sdk did_peer::mint_tsp_peer), the /vti/flow/hcp-fetch/0.1 code, handling of fetch-request and issued pushes, the pushed grant recorded before the ack, bounded offers and waits, and fail-closed expiry checks. Ports the vta-agent-memory one-scan cases and vendors its hcp-fetch.json vector with its source.

- **vta-sdk**: Sealed transfer v2 over X-Wing (MLKEM768-X25519) ([#3090](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3090))

A second sealed-transfer suite, its own protocol: X-Wing (HPKE KEM 0x647a),
  HKDF-SHA256, ChaCha20-Poly1305 under the info string
  `vta-sealed-transfer/v2`, so a bundle recorded today stays confidential
  against a later quantum computer while X25519 still holds if ML-KEM falls
  (post-quantum design note §5.3).

  - The consumer's request names the suite. A version 2 `BootstrapRequest`
    carries `kem_key`, the X-Wing key derived from the consumer's Ed25519 seed
    (1216 bytes, too large for a did:key), and `kem_key_proof`, the client_did
    key's signature over the key and the request nonce.
    `BootstrapRequest::recipient()` checks the binding; producers seal with
    `seal_payload_to(&Recipient, ...)`.
  - The armor's `Version` header (1 or 2) is in every chunk's AAD.
  - `open_bundle_v2` refuses a v1 bundle (`SealedTransferError::Downgrade`), so a
    relay cannot strip the key and have the bundle sealed under X25519 alone.
  - A v2 `DidSigned` assertion signs under `vta-sealed-transfer/v2\0` and binds
    SHA-256 of the consumer's KEM key (`verify_producer_assertion_v2_with_pubkey`).
  - v1 is unchanged and stays openable.



### Security

- **vta-sdk**: Match a TSP reply only from the peer the request was sent to ([#3081](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3081))

TSP request/response correlation matched a reply on its threadId, or an
  echoed nonce, alone. Replies are now matched only when the sender VID the
  TSP unpack proved is the peer the request was addressed to, as DIDComm
  replies already are in affinidi-messaging-delivery.

  - TspDemux::register records the peer; route takes the proven sender and
    requires it to match (new tsp_demux::from_peer, comparing DID identities
    without fragment or did:scid src).
  - DIDCommSession's TSP leg passes the inbound frame's sender when the
    transport marks it verified; TspSession passes the unpacked
    Application sender; TspPingSession::ping checks the pong's sender.
  - A matching document from another sender is handled like any other
    uncorrelated frame (parked or returned as a push), so pushes still
    reach receive_next_tsp / receive.

  No public API change: TspDemux is crate-private.



## [0.105.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.104.0...vta-sdk-v0.105.0) — 2026-12-06


### Added

- **vta-sdk**: Require a proof under every published attestation algorithm (VTI-KEY-222) ([#3066](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3066))

* feat(vta-sdk)!: require a proof under every published attestation algorithm (VTI-KEY-222)

  Where a signer's DID document binds attestation keys of more than one
  algorithm, verify_proof_set now requires a verifying proof under each
  one whose cryptosuite this build implements. A hybrid Ed25519 +
  ML-DSA-44 set with either proof stripped is refused, although the
  remaining proof verifies.

  PurposeVmResolver gains a required `published_key_types` method (the
  breaking change): TrustTaskVmResolver reads it from the resolved DID
  document (did:key publishes one algorithm), and the vault, VTC and
  witness resolvers delegate to it. A single-algorithm signer is
  unaffected.

- **vta-service**: Vta/dids/resolve trust task (SEC-4254) ([#3060](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3060))

Serves vta/dids/resolve/0.1 (trustoverip/dtgwg-trust-tasks-tf #1508): an
  authenticated holder resolves any DID through its VTA, under the VTA's
  public-hosts-only egress policy, so a browser wallet that cannot vet DNS
  answers never fetches a DID host itself (SSRF through DNS rebinding).



### Security

- Close remaining low findings in wipe, vault retry, room head, auth challenge and counters (SEC-4254) ([#3080](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3080))

- VTI-B029: memory wipe re-lists after each delete pass (at most 4 passes)
    and fails naming the survivors if the context is still not empty.
  - VTI-B062: vault/upsert/0.4 is classified Keyed, not RetrySafe, so it is
    never blind-resent after a lost reply and is deduped on the idempotency key.
  - VTI-B158: the room head scan is validated against the head row (the
    room's sequence lock) and rescanned if a write landed during it.
  - VTI-B142: the unenrolled-challenge warning is bounded by a process-wide
    windowed budget, with a summary line per window.
  - VTI-B143: unenrolled subjects take the per-DID cap lock, make the same
    pending-challenge read and an empty take_session claim, so both paths do
    equivalent store work. Nothing is persisted.
  - VTI-B191: counter allocation locks per counter key (weak-reference map)
    instead of one process-wide mutex, with concurrency tests.
  - cnm-cli: the config-session warning prints sessions_path(), which fixes
    the dead-code clippy failure and the wrong path on macOS.

- Close check-then-act races with atomic store writes (SEC-4254) ([#3074](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3074))

Replace read-then-write sequences with the store's existing atomic
  primitives (insert_if_absent, move_if_unchanged, conditional batches) or,
  where none fits, a per-key serialisation, and add concurrency tests that
  race the operations.

  - VTI-B083: internal key create. vta-keys `internal::generate` stores the
    secret with insert_raw_if_absent; the KeyRecord write is insert_if_absent.
    Concurrent creates of one id no longer overwrite the winner's secret.
  - VTI-B098: acl/swap-key checks newSubject against the verified holder
    inside the operation (new `swap_acl_to`) before anything is written, and
    the rotation is one move_acl_entry_if_unchanged instead of store+delete.
  - VTI-B173: acl create is one conditional batch: subject absent and the
    granter's own row unchanged since its authority was checked.
  - VTI-B064: the SDK's file session backend replaces sessions.json by
    temp file + fsync + rename under an exclusive lock file, and refuses to
    overwrite a file that does not parse.
  - VTI-B125: member departure re-checks "nothing left to remove" under the
    executor's lock, so a racing second removal is notFound rather than a
    second departure, audit row and notice.
  - VTI-B132 (and B183): join submit is serialised per applicant from the
    open-request check to the store, so one applicant cannot hold two open
    requests.
  - VTI-B147: every write of a room row is a compare-and-set (update_room),
    so an epoch prune and a record write cannot roll back each other's
    next_version / epoch_floor; advance_epoch is atomic too, and
    create_room uses insert_if_absent.
  - VTI-B155: put_record and curate_record make the record write
    conditional on the row they checked, so expected_version / create-only
    hold without relying on the caller's lock.
  - VTI-B091: room anchor publish pins expected_version_id to the log head
    its witness check read.

- **secrets**: Refuse argv keys and cleartext seed backends (SEC-4254) ([#3071](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3071))

Secrets at rest and key handling batch (VTI-B008, B011, B016, B019, B023,
  B039, B040, B067, B159, B169, B184).

  - vta-mcp / vtc-mcp refuse key material on argv (--agent-key, --holder-key,
    --hcp-client-key, inline --agent-secrets / --hcp-client-secrets JSON) and
    name the env var or file path to use instead.
  - A hardened VTA refuses to set up or start over a plaintext or config-seed
    master seed; VTA_HARDENED_ALLOW_INSECURE_SEED_BACKEND=1 is the dev opt-in.
  - Non-interactive hardened setup mints a random storage_key_salt when omitted.
  - The VTC no longer falls back to a plaintext secret file implicitly; set
    backend = "plaintext" explicitly.
  - room-host needs --secrets, or --allow-plaintext-identity, when it holds an
    identity; the mirror config is refused unless owner-only
    (vti_common::secure_file::ensure_file_owner_only).
  - The SDK file session backend re-hardens sessions.json before reading it and
    refuses one it cannot make owner-only.
  - The seed cache wipes an expired seed at expiry, not at the next read.
  - .gitignore excepts only /deploy/nitro/config.toml, not deploy/**.

- Refuse unsigned refusals and fail closed in authorization gates (SEC-4254) ([#3070](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3070))

A refusal the counterparty is expected to sign is held to the same rule as a
  result, and a store error inside an authorization gate denies.

  - VTI-B053 (vta-sdk): trust-task-error replies are verified like results,
    including the REST non-2xx path; an absent proof is the new typed
    VtaError::UnsignedReply unless trusting_unsigned_replies is set.
  - VTI-B060 (Medium): provision/integration replies are load-bearing - an
    unsigned one is refused even under trusting_unsigned_replies. The in-band
    digestMultibase cannot anchor the bundle; the reply proof is the anchor.
  - VTI-B058: the provision authorization probe verifies first and labels any
    finding read from an unsigned answer as unverified.
  - VTI-B086 (vta-service): outbound verify_reply refuses unsigned refusals
    under SignedByRecipient, so a forged hostRefused cannot discard a pending
    epoch advance.
  - VTI-B160 (vti-trust-task-server): a success the configured signer cannot
    sign is withheld as 500 internalError (not retryable), as the VTA does.
  - VTI-B092: refuse_if_caught refuses the write when the root history cannot
    be read.
  - VTI-B187 (vtc-service): member and role lookup failures in room creation
    governance are faults, not a stranger with no role.

- Sanitize untrusted text before printing or logging (SEC-4254) ([#3064](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3064))

Add one shared helper, vta_sdk::untrusted_text::sanitize_display (and
  sanitize_display_bounded / is_unsafe_display_char): escapes control
  characters (C0, DEL, C1, so ANSI CSI/OSC and CR/LF) and Unicode format
  characters (bidi overrides and isolates, zero-width) visibly, and bounds
  the length with a marker naming what was dropped. It lives in vta-sdk so
  the SDK, vti-common, the CLIs, vta-service and vta-mobile-core all reach it.

  Applied at every print and tracing field the report flagged:
  - VTI-B012 cnm backup import/export: envelope fields, VTC message and
    keyspace counts (counts list capped at 64 lines).
  - VTI-B030 pnm memory recall/plant output.
  - VTI-B032 consent approval prompt (approver set, fallback digest).
  - VTI-B054 trust-task error message bounded and escaped on parse.
  - VTI-B043 consent display_hint escaped and bounded in the mobile core.
  - VTI-B074 device rename log; a heartbeat display name carrying control or
    format characters is now ignored like any other malformed name.
  - VTI-B100 consent.revoke / consent.approver-set audit detail recorded as a
    JSON object instead of key=value text a value could extend.
  - VTI-B144 unauthenticated DID in the auth-challenge warning (128 chars).
  - VTI-B178 approver VIDs with whitespace or control characters are refused
    at approver-set; consent and step-up push logs escape approver/mediator.
  - VTI-B017 enclave-proxy escapes and bounds enclave log lines before
    printing them on the parent (local mirror: the crate is standalone).
  cnm's terminal_safe now uses the shared character predicate.

  Plaintext hops to DID- or operator-named hosts:
  - VTI-B018 pnm refuses a ws:// resolver URL to a non-loopback host, at
    `pnm config resolver-url` and when loading a hand-edited config.
  - VTI-B163 enclave-proxy refuses a ws:// or http:// mediator endpoint from
    a DID document unless the host is loopback.

- **vta-sdk**: Accept only the cryptosuites VTI verifies policy for ([#3065](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3065))

Data Integrity verification across the workspace now restricts the proof cryptosuite to the JCS suites (eddsa-jcs-2022, ecdsa-jcs-2019, mldsa44-jcs-2024), listed once in vta_sdk::data_integrity_suites. Proofs in other suites, including RDFC-canonicalized ones, no longer verify. The vault records a received DI credential's format from its verified proof suites.

- Declare rustls prefer-post-quantum so self-built providers prefer the hybrid ([#3061](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3061))

Clients that build their own rustls provider rather than use the process
  default call aws_lc_rs::default_provider(). The AWS SDK's
  aws-smithy-http-client is one of them: it serves the Secrets Manager seed
  store, discovery and the TEE KMS/DynamoDB paths, and its custom-provider
  hook sits behind the aws_sdk_unstable cfg. That provider offers
  X25519MLKEM768 first only with rustls's prefer-post-quantum feature.

  The workspace received that feature by accident of unification. It now
  declares it on the workspace rustls dependency, and a test pins that the
  library default provider prefers the hybrid (post-quantum-vta design
  note, section 5.5).

- **vta-service**: Replacing a UV key needs the current key's approval (SEC-4254) ([#3059](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3059))

The UV key is the second factor for signing a grant. The transport key that
  authenticates `device/heartbeat` is the first. Until now a heartbeat could
  replace a `hardwareKey`, `prfSealedKey`, `webauthn` or `remoteApprover` UV
  key with the transport key alone. Whoever held a copied browser profile
  could swap the second factor for one they controlled and then have grants
  signed for the member. Only `vtaPin` required the current factor.

  A heartbeat that replaces a UV key of any kind, with a key of any kind, must
  now carry the current key's approval under
  `ext["org.openvtc.uv-key-change"]`. Enrolling where there is no UV key needs
  nothing extra.

  - `vtaPin`: `{ pinProof }`, as before.
  - `hardwareKey`, `prfSealedKey`: `{ decision }`, a `task-consent/decision/0.2`
    signed by the current key.
  - `webauthn`: `{ decision }` signed by the transport key, with a
    user-verified assertion from the enrolled passkey as evidence.
  - `remoteApprover`: `{ decision }` signed by the enrolled approver's
    `did:key`, or `{ "remote": true }` to have the VTA ask the phone.

  The decision is addressed to this VTA, has `issuedAt` within five minutes,
  and approves `payloadDigest == challenge ==` SHA-256 over
  `org.openvtc.uv-key-change/v1|` followed by the JCS form of the new
  enrolment exactly as sent. The domain prefix means no grant decision can
  authorise a key change. A decision's `id` is spent when it authorises a
  change, so it is single use. Refusals ride `details.code`:
  `device:uvKeyChangeProofRequired` / `device:uvKeyChangeProofInvalid`. Every
  replacement and every refused replacement writes a `device.uv-key.replace`
  audit row and logs at `warn` with `security_alert = true`.

  Remote flow (`operations::uv_key_change`): a browser cannot sign as its
  phone, so it sends `{ "remote": true }`. The VTA raises a task-consent
  request bound to the enrolled approver, with one `uvKeyChange` effect
  showing `before` and `after`. It answers `device:uvKeyChangePending` with
  the match code and `expiresAt` (180 s). The browser polls with the same
  heartbeat. When the phone's ordinary decision arrives, the next poll takes
  it, verifies it exactly as an inline decision is verified, and applies the
  change. Further refusal codes: `uvKeyChangeDeclined`, `uvKeyChangeExpired`,
  `uvKeyChangeTooMany` (two in flight per device) and `uvKeyChangeBusy`.

- **vta-sdk**: Prefer the X25519MLKEM768 hybrid key exchange on outbound TLS ([#3057](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3057))

install_default_crypto_provider now installs the aws-lc-rs provider with
  its key-exchange groups set explicitly: X25519MLKEM768 (RFC 10024) first,
  then X25519, P-256 and P-384. Previously the order depended on rustls's
  prefer-post-quantum feature. This workspace receives that feature only
  through feature unification, and without it rustls 0.23.46 offers the
  hybrid last.

  reqwest and every client built through ClientConfig::builder() take
  their groups from the process default. That covers the VTA's REST
  transports and the foreign-fetch client, and the Vault, GCP and Azure
  secret backends. A server that supports the hybrid now always negotiates
  it, so a recorded session cannot be decrypted later by a quantum-capable
  adversary (post-quantum-vta design note, section 5.5).

  The AWS SDK builds its own provider and is not covered. It needs its own
  HTTP client, together with the strict profile for secret links, in a
  follow-up.



## [0.104.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.103.0...vta-sdk-v0.104.0) — 2026-12-05


### Added

- **vta-sdk**: A typed client method for every client-sent hcp/* task ([#3039](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3039))

VtaClient gains hcp_* methods for the hcp/* tasks that had none, each at
  its current pinned version, taking the generated payload and answering the
  generated response: entries get/revise/withdraw (0.3), hard-delete, confirm,
  set-categories, restrict-purposes; grants read-own, relinquish, list;
  shares/report; directives list/remove; rules set/list/remove; export and
  import (0.2); and the chunked export/initiate, import/initiate,
  transfer/{get-chunk,put-chunk,end} and import/finalize.

  hcp_export_chunked and hcp_import_chunked run the whole chunked exchange
  (the backup family's chunkedTrustTask): each chunk verified against the
  manifest, the whole against its digest and size, every chunk request under
  VtaClient::idempotent, and the transfer ended once held or, best-effort, on
  failure.

  Unit tests check each payload's shape against its pinned schema, the chunk
  verification, and a census that every client-sent hcp/* task has a method
  at its current version.

- **webauthn**: Own WebAuthn relying party; drop webauthn-rs and OpenSSL ([#3033](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3033))

* feat(webauthn)!: own WebAuthn relying party; drop webauthn-rs and OpenSSL

  Replace webauthn-rs / webauthn-rs-proto 0.5 with vti_webauthn::rp, a
  WebAuthn Level 3 relying party over aws-lc-rs and ciborium. vta-service and
  vtc-service no longer link OpenSSL; nothing in the workspace does.

  Ed25519 (COSE -8), ES256 and RS256 are verified. The options sent to browsers
  are byte-identical, stored Passkey records load and are written back in the
  same JSON (rollback-safe), and ceremony states written before the upgrade
  still finish. States written after it do not survive a rollback: a ceremony
  in flight then must be started again.

- **hcp**: Management Client keys for several devices, with delayed removal ([#3034](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3034))

* feat(hcp)!: Management Client keys for several devices (trust-tasks-tf #1505)

  The Management Client becomes an ordered list of up to 8 keys with one
  primary. hcp/management-client/set gains action (set|add|remove|primary)
  and compromised/compromisedSince on remove, with tooManyKeys, notListed
  and lastKey; get reports keys, maxKeys and formerKeys.

  Any listed key governs, mints and presents a Management Client token,
  asks hcp/grants/fetch-request and answers the HCP task-consent decision;
  a held request is put to the primary. The stored record keeps a key
  history, never deleted, that decides provenance: a write by a key marked
  compromised from before it is withheld from Context Clients until the
  person confirms it from a sound key. The person's subject.id derives
  from the first key stored, so it is one id whichever key acts. A record
  holding one stored DID is read as a one-key list.

  pnm hcp management-client gains add, remove [--compromised [--since]]
  and primary; the SDK gains the matching calls. Both specs re-pinned.

- **hcp**: Context sources set/get 0.1; memory list 0.4 and get 0.3 name the writer ([#3031](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3031))

* feat(hcp): context sources set/get 0.1; memory list 0.4 and get 0.3 name the writer

  Serves dtgwg-trust-tasks-tf #1503 and #1504.

  - vta/memory/list 0.4 and get 0.3 return each item's read-only writer:
    the stored writer DID of that version, or null when none was recorded.
    A put carrying writer fails the closed schema; a writer in ext is
    ignored. Older versions are unchanged.
  - hcp/context-sources/set 0.1: only the Management Client in effect sets
    the person's HCP context over agent memory (one source). The checks run
    in the spec's order: tooManySources, unknownContext, invalidMap
    (duplicatePrefix, prefixExcluded, fallbackExcluded, with excludedPrefix
    and excludedBy), categoryNotAccepted. A changed setting is audited
    first, failing closed, then stored in one backed-up row with the signed
    request. Switching contexts deletes nothing.
  - hcp/context-sources/get 0.1: the Management Client or any proven admin
    reads the setting, maxSources and providerExcludedPrefixes.
  - Provider exclusions: credential/ is always kept out of HCP. Classification
    applies it first and fails closed, and a set mapping a prefix under it is
    refused prefixExcluded, excludedBy provider.
  - vta_hcp::context_sources holds the checks, longest-prefix classification,
    created-entry keys and provenance; operations::hcp::context_items is the
    classified, writer-attributed view HCP reads will build on.
  - SDK methods, census lists, retry classes, conformance witnesses, design
    note and CLAUDE.md updates.

- **hcp**: One-scan grant request (fetch-request 0.1, issued 0.1) ([#3030](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3030))

* feat(hcp)!: one-scan grant request (fetch-request 0.1, issued 0.1)

  The Management Client asks the VTA to fetch a site's signed
  hcp/grants/request (leg A); the VTA fetches it over the outbound path
  (leg B), verifies it over the document as received, holds it for the
  person's consent, and on approval pushes the grant to the site as
  hcp/grants/issued through the push engine (questions 77 and 78).

- **hcp**: Management Client tasks, request 0.3 and per-grant notice delivery ([#3029](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3029))

VTI support for dtgwg-trust-tasks-tf #1501 (the suite's questions 74, 76).

  - Pins hcp/management-client/{get,set}/0.1, hcp/grants/request/0.3 and
    hcp/disclosures/summary/0.2.
  - The Management Client in effect is [hcp] management_client, else the
    DID set through hcp/management-client/set while still an unrestricted
    admin (kept in the new backed-up hcp_settings keyspace), else the sole
    unrestricted admin, else none. get answers any admin with the source,
    per-transport sightings (vti_common::tsp_reach::sightings) and
    readiness; set follows the spec's rules (fixedByProvider, notEligible,
    unchanged, alreadySet unless the current one replaces itself) and is
    audited before a compare-and-set write.
  - grants/request 0.3 refuses a first submission with no Management
    Client as managementClientNotConfigured {reason, setWith}; 0.1 and 0.2
    keep unavailable. A hold awaiting election names electBy in the 0.3
    hint.
  - disclosures/summary 0.2 gives each revoked grant its notice delivery
    (status, attempts, lastAttemptAt, lastOutcome; notOwed with none). The
    push engine reports each settled attempt through
    PushReissuer::attempt_settled.
  - SDK methods, pnm hcp management-client get|set, census lists and docs.

- **specs**: Pin the latest trust task versions ([#3024](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3024))

Re-resolve every pin against https://trusttasks.org and pin the newer
  versions of tasks VTI already speaks.

  - Drafts changed in place, re-pinned: the auth/oob request, claim,
    identify, prove, respond, grant and redeem versions served now,
    auth/step-up/approve-request 0.5, push/register 0.2, rooms/keys/list
    0.2 and rooms/records/put 0.1-0.5 (deprecation notes only), and
    rooms/{epoch,keys}/chain 0.3, whose EpochFloorAuthority text adds the
    notAhead check and states that its recipient and age are not checked.
    The key holder already does all three (room_group::verify_floor_authority).
  - Newly pinned beside the versions served: auth/oob claim 0.3, grant 0.4,
    identify 0.2, prove 0.4, redeem 0.3, request 0.3 and respond 0.4 (device
    enrolment, 4-digit match numbers); auth/step-up/approve-request 0.6;
    push/register 0.3 (selfControl); rooms/records/put 0.6 (2 MiB request
    documents); vta/did-templates/{create,get,list,update} 3.2 (keyRoles,
    schemaVersion 3). None is served or sent yet; the versions still
    served carry allow(deprecated) with the reason.
  - vta-sdk: room_list asks rooms/keys/list 0.3, falling back to 0.2 at a
    VTA without it, and answers the 0.3 response (readMarker under
    includePersonal).
  - vti-rooms holds an open record's members to put 0.6's schema, whose
    members are 0.5's.

  Not pinned: vta/webvh/dids/rotate-keys 2.0 and update 2.1, retired in the
  registry in favour of vta/dids/keys/rotate and vta/dids/update.

- **hcp**: Persistent grants by election, and renewal (C9) ([#3022](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3022))

* feat(hcp)!: persistent grants by election, and renewal (C9)

  Implements the hcp/grants/request 0.2, hcp/grants/elect 0.1 and
  hcp/grants/renew 0.1 pins (HCP 6.1.4, 13.4, 13.6).

  - A request asking for a persistent grant tells the person when the
    election closes: task-consent/request carries
    ext["vnd.trusttasks.hcp-carriage"].electBy (the hold's expiry plus the
    policy election window, 5 minutes by default).
  - Approving such a request issues nothing: the hold awaits the election.
    hcp/grants/elect, from the Management Client, issues the grant once,
    persistent or temporary; a second election is alreadyElected and one
    after electBy electionClosed, both naming the grant in details. Past
    electBy the grant is issued temporary with election none.
  - hcp/grants/request/0.2 answers with election (persistent, declined or
    none); 0.1 is still served, answering as before.
  - hcp/grants/renew issues a new 24 h token under a persistent grant to the
    client it was issued to, proven by its signature and presenting no token.
    Any other client is permissionDenied, recorded as a denied issuance;
    then grantRevoked, grantExpired and renewalLapsed (policy
    renewal_horizon, 30 days by default, at most a year), none retryable.
    The renewal is recorded before the token is minted.
  - Audit: hcp.grant.issued gains election and electionModality.
  - vta-sdk: hcp_grants_request sends request 0.2 and hcp_entries_create
    sends create 0.2 (a required purpose); new hcp_grants_elect and
    hcp_grants_renew; the three tasks are catalogued and classified for
    retry (request and renew retry-safe, elect keyed).
  - vta-mcp: requests are 0.2, and a persistent grant's token is renewed
    before a query once it has under a minute left; a refused renewal ends
    the handle.
  - The MCP guard classifies elect as sensitive and renew as mutating.



## [0.103.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.102.1...vta-sdk-v0.103.0) — 2026-12-04


### Added

- **vta-sdk**: An opt-in connect that keeps the mediator inbox ([#3015](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3015))

* feat(vta-sdk)!: an opt-in connect that keeps the mediator inbox

  `DIDCommSession`'s connect deletes every message queued in the client's
  mediator inbox. Right for a CLI that connects per command; wrong for a
  long-running session such as an agent's `serve`, whose inbox holds what was
  sent while it was away (an introduction, a credential grant, a chat, a
  room offer) and what arrives while it reconnects. Those were deleted
  unread.

  `ConnectOptions` (`#[non_exhaustive]`) carries `flush_inbox`, default
  `true`, so every existing caller connects as before.
  `ConnectOptions::keep_inbox()` turns the flush off: turning live delivery
  on makes the mediator deliver what is queued, so the session's dispatcher
  receives it through the live stream and deletes each message once, as it
  does any other.

  The options reach every connect: `DIDCommSession::{connect_with_options,
  connect_on_with_options, connect_with_secrets_options,
  connect_with_secrets_on_options}`, `VtaClient::{connect_didcomm,
  connect_didcomm_on, connect_didcomm_bundle,
  connect_didcomm_bundle_on}_with_options`, and `AgentConnect`'s new
  `connect_options` field with the `keep_inbox()` and `connect_options()`
  setters. The existing constructors delegate with the default.



### Security

- **vta-service**: A vtaPin verifier that cannot make a proof ([#3018](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3018))

* security(vta-service)!: a vtaPin verifier that cannot make a proof

  A vtaPin UV key enrolled K (the browser's PBKDF2 output) as its verifier and
  proved a PIN with HMAC-SHA256(K, message). Checking an HMAC needs its key, so
  the VTA stored K: anyone who could read that ACL-keyspace row (a backup, a
  replica, a log) could make a valid pinProof for any grant without the PIN and
  without meeting the guess limit.



## [0.102.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.102.0...vta-sdk-v0.102.1) — 2026-12-03


### Added

- **hcp**: Serve HCP 324c4ee's create 0.2, revise and withdraw 0.3, import 0.2 ([#3008](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3008))

The VTA side of dtgwg-trust-tasks-tf #1492. A required write purpose,
  checked against a client's grant (HCP 6.1.5.2) and recorded for the
  Management Client (question 70); the completion-only result (HCP 5.6),
  including a redelivered create or revise at or after its useUntil, at
  create's own redelivery path and the spine's duplicate-execution record
  (question 71). Import 0.2 is 0.1 read both ways; chunked finalize stages a
  valid 0.2 result. The superseded versions are served unchanged.



## [0.102.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.101.0...vta-sdk-v0.102.0) — 2026-12-03


### Added

- **hcp**: Chunked HCP export and import ([#3004](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3004))

* feat(hcp)!: chunked HCP export and import

  Serves the six tasks of trust-tasks-tf #1486, all 0.1, behind the `hcp`
  feature: `hcp/export/initiate`, `hcp/import/initiate`,
  `hcp/transfer/put-chunk`, `hcp/transfer/get-chunk`, `hcp/import/finalize`
  and `hcp/transfer/end`. An export or import too large for one Trust Task
  document moves in the backup family's `chunkedTrustTask` chunks, reusing
  `vti_common::backup_transfer::chunked` unchanged (staging, the manifest,
  digest checks, sliding expiry, the sweeper).

  - export/initiate is authorized as `hcp/export` and stages exactly the
    document `hcp/export/0.1` answers (`vta_hcp::export::export_document`),
    recording one `context.exported` before anything is staged; an export
    over the transfer's 64 MiB bound is `tooLarge` and records nothing.
  - import/initiate is authorized as `hcp/import` and commits the digest,
    size and per-chunk digests, `dryRun` and `categoryMap`; finalize
    assembles and verifies the upload, runs exactly `hcp/import`'s import
    (all or nothing, its outcomes and events, an erased entry never
    reinstated), discards the upload and stages the result; never twice.
  - A transfer belongs to the VID that opened it: anyone else gets the
    task's `notFound`. The opener's authority (still the enrolled
    Management Client, proven each request; the opening management token's
    expiry) is held for its life, and when it ends the transfer is ended
    (`terminalState`). The binding keeps the token's expiry, never the
    token or its hash.
  - Staged bytes live in the new `hcp_transfers` keyspace (excluded from
    backup) and `<data_dir>/hcp-transfers`; a hard delete ends every
    transfer whose bytes name the erased entry; `get-chunk` is classified
    `Secret`, so no chunk is kept in the duplicate-execution record.
  - `vti_common::backup_transfer::chunked::get_chunk_for` serves a chunk to
    an owner whose authority the caller established (additive).

  Breaking (vta-service): `HcpState` gains `transfers` and `transfer_dir`,
  and `HcpState::build` takes the transfer directory.

  The six pins come from a registry built from the #1486 branch, with the
  lock's registry reset to https://trusttasks.org; they must be refreshed
  from trusttasks.org once #1486 merges and publishes.



## [0.101.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.100.0...vta-sdk-v0.101.0) — 2026-12-02


### Added

- **vta**: Sign checkpoints over the audit log's hash chain ([#3001](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3001))

The VTA's audit log is a hash chain, and an unkeyed one: anyone who can
  write the store can restamp it after an edit, or cut its tail and leave a
  shorter chain that still verifies. The VTC already signs checkpoints over its
  log ([#708](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/708)); the VTA did not. Every HCP event is a row of this log, so the HCP
  audit log stood at HCP 8.7's `hash-chained` level.

- **hcp**: Serve hcp/import for the Management Client ([#2997](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2997))

* feat(hcp)!: serve hcp/import for the Management Client

  The Management Client loads an HCP export into the person's instance
  (HCP 5.4.3), the counterpart of hcp/export ([#2979](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2979)), pulled forward from V2.

  - Management Client only: DID-proven with no token, or a Management Client
    token; a Context Client's token and a caller without the admin role are
    permissionDenied.
  - The whole export is read first, from the payload as received: a standing
    rule with neither operators nor requires refuses the import with
    malformedRequest and nothing written.
  - One outcome per entry: a deleted entry (never reinstated) and an exact
    duplicate are skipped; an id held with other content (never overwritten),
    or an entry this VTA does not accept (entry 2.0, person-declared, no
    evidence or relationships, and a record that renders as a complete Entry),
    is rejected; the rest are imported with their version, assertion and
    exported provenance (EntryAuthorRecord::Imported).
  - categoryMap replacements record context.recategorized; standing rules and
    directives are applied as the person's own under their own ids (rule.set,
    directive.set), and a rule may end a grant as hcp/rules/set does.
  - context.imported lists each entry's id and outcome; every event is recorded
    before anything is written, failing closed. A dry run records and writes
    nothing.

  Breaking for vta-hcp: HcpEventKind::ContextImported changes the type of
  HcpEventKind::ALL. HcpProvider::import has a default; EntryAuthorRecord and
  HcpEvent are #[non_exhaustive].

- **hcp**: Serve hcp/rules/{set,list,remove} and enforce standing rules ([#2992](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2992))

The Management Client sets, lists and removes standing rules (HCP 6.3), by
  its proof alone or with a Management Client token; a Context Client's token
  is permissionDenied. ruleId, effect, setBy and createdAt are the provider's;
  rule.set and rule.removed are recorded before the change, failing closed; an
  unknown or removed ruleId is permissionDenied (question 27).

  A rule binds from the moment it is set: the per-request check refuses a named
  category it denies the grant's Client Operator and drops denied ones from a
  query naming none; an entry any category of which is denied is withheld from
  query, get, revise and withdraw; a live grant every category of which is
  denied is revoked, grant.revoked recorded and its notice pushed. A new grant
  never reaches a denied category, the consent checklist marks each excluded
  one (HCP 6.1.6), and a request every category of which is denied is never
  issued. The export now carries the rules.

  The VTA records no client conformance claim (HCP 18.1), so a rule with
  requires applies to every client of its operators; it issues no detail
  carrying onwardSharing, so no notTo to extend. Rules live in hcp_directives
  under rule:.

  Breaking for vta-hcp: HcpEventKind::{RuleSet,RuleRemoved} change the type of
  HcpEventKind::ALL.

- **hcp**: Serve hcp/grants/list and hcp/directives/{list,remove} ([#2991](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2991))

Pulled forward from V2 for Keyring, the Management Client.

  hcp/grants/list/0.1 (HCP 9.4.6): the Management Client, DID-proven with no
  token or with a Management Client token, is listed the person's grants with
  the status asked for (active when none is), each with its status now
  (revoked once tombstoned, expired past expiresAt), paged by an opaque cursor
  bound to the status. A Context Client presenting its own token is listed its
  own grant alone, delegation withheld (the suite's question 19), so the agent
  is admitted to this task beside its others. Reading a list records no event.

  hcp/directives/list/0.1 and hcp/directives/remove/0.1 (HCP 6.4, 9.4.15):
  governance, the Management Client's. The list is every directive held,
  oldest first. A removal records directive.removed (id, action, effect,
  categories, operators, setBy; never the text) before the directive is
  forgotten, failing closed; an unknown or already-removed directiveId is
  permissionDenied (question 27).

  Breaking for vta-hcp: HcpEventKind::DirectiveRemoved changes the type of
  HcpEventKind::ALL. The new HcpProvider methods have defaults and
  NotPermittedCause (non_exhaustive) gains UnknownDirective.

- **hcp**: Serve hcp/entries/{hard-delete,confirm,set-categories,restrict-purposes} for the Management Client ([#2990](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2990))

* feat(hcp)!: serve hcp/entries/{hard-delete,confirm,set-categories,restrict-purposes} for the Management Client

  Pulled forward from V2 so Keyring can govern an entry it names by entryId:

  - hard-delete (HCP 5.4.2): erases the entry and every version in one
    compare-and-set batch; nothing returns it again (get, query, export); a
    second hard delete is the same permissionDenied as an unknown entry.
  - confirm (HCP 3.8, 4.7.3): appends a confirmation record (the person's own
    subject.id as confirmedBy) to the current version; rejected sets the entry
    deleted, confirmed sets it active; a Context Client's disclosure carries the
    standing; a revision starts with none.
  - set-categories (HCP 4.2.1, 4.5): replaces the categories whole; the grants
    that reach the entry follow at once.
  - restrict-purposes (HCP 4.2.6, 9.4.10): sets or removes the person's
    narrowing (an empty list permits nothing, null removes it), honoured with
    the asserter's list by query and get, and kept by a revision.

  None of the three makes a new version; a stale expectedVersion is
  hcp:versionConflict after the authorization checks. Each records
  context.hardDeleted, context.confirmed, context.recategorized or
  context.restricted before the change, failing closed. Governance: Keyring,
  DID-proven with no token or with a management token; a Context Client's
  token, a caller without the admin role and the agent are permissionDenied.

  Breaking for vta-hcp: four HcpEventKind variants change the type of
  HcpEventKind::ALL, and EntryRecord gains confirmations and
  restricted_purposes (both default when absent, so stored rows read
  unchanged). The provider methods have defaults.

- **vta-sdk**: Keep the granter a key swap answers with, as SessionStore::granted_by ([#2985](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2985))

A client handed a throwaway key is rotated onto its own key by
  ensure_authenticated / connect (acl/swap-key/0.1). The swap answers with the
  entry it moved, createdBy included and preserved exactly (VTI-CLT-029), but
  rotate_key_over_client discarded it. The rotated DID cannot read its entry
  back: it holds no admin or initiator role, so acl/show is refused, and whoami
  does not carry createdBy. An agent that must check who granted its pairing
  therefore had no way to learn it.

  The session now records the answer's createdBy, and
  SessionStore::granted_by(key) returns it. Session is private and the field is
  serde-defaulted, so stored sessions read unchanged; nothing public changes
  shape. A client that swaps its key itself already gets the whole entry from
  VtaClient::swap_acl / swap_acl_for.



### Security

- **vta**: An ACL entry can limit which rooms it presents in ([#2993](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2993))

* security(vta)!: an ACL entry can limit which rooms it presents in

  An entry may name the rooms its subject presents or acts in as the person,
  AclEntry::presentation_rooms, carried on the wire as
  ext["org.openvtc.rooms"] on acl/grant/0.3 and acl/update/0.3. Absent is
  every room, an array is only those rooms, and an empty array is no room,
  never a wildcard; null on an update clears it.

  The gate, room_member::require_room_in_scope, reads the stored entry on
  every request and sits at each chokepoint that acts as a persona:
  room_oracle::principals (rooms/keys/present, act) and room_member's
  acting, acting_as and member_as (seal with signAsPrincipal and the member
  tasks). rooms/keys/list leaves out-of-scope rooms out. A granter limited
  to rooms can grant only a subset (VTI-ACL-053). pnm acl rooms sets it.

- **rooms**: Raise an epoch floor only on the room admin's prune ([#2994](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2994))

A floor makes a member's key holder discard keys for good, and until now it
  was raised on a bare number: relayed by the member's client on
  rooms/keys/chain/0.2, or served by whichever host the caller named on backfill
  and catch-up. Nothing maps a room to its host, so a host's number is not the
  room's decision (trust-tasks-tf #1477, EpochFloorAuthority).

  Hosts keep each prune request exactly as received and serve it as
  epochFloorAuthority on rooms/epoch/chain/0.3 (vti_rooms_host::dispatch_received).
  The VTA raises its floor only on a verified authority: a prune of this room,
  its proof made by its issuer, a chain from the room conferring admin at its
  issuedAt, not withdrawn (vti_rooms_dtg::floor, room_group::verified_floor).
  rooms/keys/chain/0.3 and rooms/keys/backfill/0.3 are served; 0.2 keeps rungs
  and raises no floor; #2947's cap is removed; backfill and catch-up fetch with
  epoch/chain 0.3, falling back to 0.2.



### Chore

- **vta-sdk,vti-common**: Remove dead legacy DIDComm protocol API ([#2987](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2987))

Management moved to Trust Tasks, but vta-sdk still exported the
  `firstperson.network/protocols/*/1.0` message-type constants and request
  and result bodies of the old raw-DIDComm management protocols. Nothing
  sends or routes them. A search of every local consumer (cierge, the
  mediator, webvh service, trust registry, ENM, VGI, VTN, push gateway, the
  browser plugin and the other Rust and JS/TS repos) found no references.

  Removed from vta-sdk:
  - the `protocols::protocol_management` module (40 services-management and
    mediator-management constants)
  - the 110 `firstperson.network` constants in `acl_management`,
    `audit_management`, `context_management`, `did_management`,
    `did_template_management`, `key_management`, `seed_management` and
    `vta_management` (including `PROTOCOL_BASE` in each)
  - the modules `acl_management::{get,list,delete}` and
    `context_management::update_did`, which held only unused bodies
  - `SwapAclBody`, `SwapAclResultBody`, `SwapKeyResponseBody`,
    `UpdateAclResultBody`, `ChangeRoleResultBody`, `GetKeyResultBody`,
    `GetContextResultBody`, `UpdateContextResultBody`, `ListDidsWebvhBody`,
    `credential_exchange::PendingListBody` and
    `protocol::EnableDidcommConflictBody`



## [0.100.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.99.0...vta-sdk-v0.100.0) — 2026-12-02


### Added

- **hcp**: Serve hcp/entries/get/0.3, purpose optional for the Management Client ([#2982](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2982))

Pins hcp/entries/get 0.3 (dtgwg-trust-tasks-tf #1473) beside 0.1 and 0.2,
  which the re-pin marks superseded, and serves it behind `hcp`.

  - With no accessToken (the enrolled Management Client, DID-proven, by
    entryId, through `tokenless_management`), `purpose` may be left out: it is
    recorded on the context.read event when stated and never checked; absent,
    the event carries no purpose (the suite's question 60).
  - With a token, `purpose` is still required: a token request without one is
    malformedRequest (`entry_ops::PURPOSE_WITH_TOKEN`); with one, 0.3 is 0.1.
  - `HcpProvider::get_entry_managed` and `entry_ops::get_managed` take the 0.3
    payload (purpose optional); 0.1 (by a management token) and 0.2 payloads
    read as 0.3 and are answered in their own version's shape. These methods are
    unreleased since #2969, so no `!`.
  - Wiring: TASK_HCP_ENTRIES_GET_0_3, dispatch, KNOWN_FEATURE_GATED_URIS,
    agent admission, event mapping, RETRY_SAFETY (ReadOnly), a conformance
    witness, HCP_URIS and the guard's pinned count (19).
  - Docs: hcp.md (the question-60 departure from HCP 5.2.2), hcp-plan.md,
    hcp-tasks.md, the three CLAUDE.md files.

- **vta**: One calendar connector for several contexts, a calendar per context, and why a way in is not offered (VTI-CAL-127 – 132) ([#2981](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2981))

* feat(vta)!: one calendar connector for several contexts, a calendar per context, and why a way in is not offered (VTI-CAL-127 – 132)

  Pins and serves vta/calendar/connectors/{create,list,show,update,remove}/0.3 and
  connectors/providers/list/0.2 (trustoverip/dtgwg-trust-tasks-tf#1471), keeping 0.2 and 0.1
  served for older clients.

  VTI-CAL-127 – 130: every context a connector writes gets a calendar of its own at the
  provider (Google, Microsoft Graph, CalDAV), named by coverage[].calendarName or
  "VTI — <context>", found again by a per-context marker (Google description, a Graph
  extended property, a CalDAV address fixed by connector and context). Each context's entries
  are written only into its own calendar. The sweeper alone makes, renames and deletes them;
  update reconciles under the lock, so its answer shows a context added `creating` and one
  dropped `removing`. Dropping a context, or the configuring party losing standing there,
  stops writing it at once, deletes its calendar with what was written, and stops its busy
  time counting there (busy_counted now checks standing). remove deletes every context's
  calendar unless keepCalendar. calendars[] (name, state; never the provider's id) is in every
  0.3 answer. list 0.3 answers each connector once across contexts. A context without standing
  is permissionDenied at 0.3, coverageInvalid before it. A connector made before has its single
  calendar adopted by its home context (renamed, its rows moved) and the others made on the
  next pass.



## [0.99.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.98.0...vta-sdk-v0.99.0) — 2026-12-01


### Added

- **hcp**: Serve entries/{get,revise,withdraw} 0.2 for the Management Client ([#2977](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2977))

* feat(hcp): serve entries/{get,revise,withdraw} 0.2 for the Management Client

  Pins hcp/entries/{get,revise,withdraw}/0.2 beside 0.1 (dtgwg-trust-tasks-tf
  `accessToken` being optional: with none, the request is the Management
  Client's, proven by its request as the enrolled admin DID with the admin role,
  the same gate as the governance tasks (question 56). It must name the entry by
  `entryId` (a `ref` is permissionDenied), and reaches the Management Client's
  entry operations from #2969: any state, the whole Entry, `directives` null,
  the person's write under no grant, events with no client. A tokenless request
  from anyone else is permissionDenied. With a token, 0.2 is handled as 0.1.

  Keyring can now edit and delete entries without a management token, which no
  HCP operation issues. The `*_managed` provider methods take the 0.2 payloads
  (a 0.1 payload always fits them); they are unreleased since #2969, so this is
  not a break. The hcp.md §12 divergence about Keyring having no `entryId` path
  is removed.

- **hcp**: Serve hcp/export for the Management Client ([#2979](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2979))

Pulls hcp/export/0.1 (HCP 5.4.1) forward from V2 so a Management Client
  (Keyring) can find the id of every entry it reads, revises or withdraws by
  entryId. HCP keeps entries/query a Context Client operation (HCP 5.1); the
  suite's path for the Management Client to list entries is export.

  - Governance: the enrolled Management Client, DID-proven with no token or
    with a Management Client token; a Context Client's token is
    permissionDenied, and the agent is refused at the ACL (export is not on
    its zero-authority hook).
  - Content: every entry the VTA holds, in every state, with its id;
    excludeDeleted, superseded versions and the audit log only where asked,
    options always naming includeVersions and includeAudit (question 42);
    the directives; rules and delegations [] (the VTA holds neither yet).
  - Size: one document under the task's 14 MiB response bound; beyond it
    hcp/export:tooLarge, never truncated, recording nothing.
  - Audit: context.exported with the options used, recorded before the answer,
    failing closed (HCP 8.1, 8.4).
  - Repeated requests: Keyed, so a re-delivered document is answered with the
    original response and no second event.

  Breaking for vta-hcp: HcpEventKind::ContextExported changes the type of
  HcpEventKind::ALL ([Self; 10]). HcpProvider::export has a default.

- **vta**: Connector ways in — Microsoft device code, provider discovery and busy from a private iCal address (VTI-CAL-119 – 126) ([#2972](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2972))

Pins and serves vta/calendar/connectors/{create,list,show,update}/0.2 and
  providers/list/0.1 beside the 0.1 tasks the browser extension still sends,
  and adds `pnm calendar connect`, a guided wizard over them.

  - providers/list (VTI-CAL-119, 125): each provider, whether it is available
    and why not, its ways in in the order recommended (a Microsoft device code
    first where a client allows it), the redirect kinds an authorization code
    accepts, whether a built-in client stands behind a way, and CalDAV's hosts.
    Never a client id or secret. Never a device code for Google.
  - Microsoft device code (VTI-CAL-120 – 122): `flow: deviceCode` opens a
    device authorization for the connector scopes alone, only for a client with
    `device_code = true` (Entra "Allow public client flows"; vta-config
    `OAuthClientConfig::device_code`, `BuiltinClient::with_device_code`). The
    user code is answered once and never recorded — create/update 0.2 are in
    BEARER_RESPONSES — and the device code is wrapped at
    `cconn-device:<id>` in external_secrets (excluded from backups). The
    connector shows `awaitingUser` while the VTA polls the token endpoint
    itself, never sooner than its interval and five seconds slower after each
    `slow_down`, from a per-connector watcher and the sweeper's minute. A
    refused or lapsed first grant goes `reauthorizationRequired` with
    `authorizationDenied` / `authorizationExpired`; a refused renewal restores
    the earlier state and keeps the earlier grant.
  - icsBusy (VTI-CAL-123, 124): busy time from a private iCalendar address,
    writing nothing. The address arrives only sealed — new additive variant
    `SealedPayloadV1::CalendarIcsAddress`, `seal_calendar_ics_address` — is
    kept as the connector's credential, and is never answered, logged, audited,
    exported or backed up. HTTPS only (webcal:// read as https://, up to three
    redirects each checked); anything not an iCalendar object is
    `addressRejected`. A new reader (`calendar_connectors/ics.rs`) keeps only
    each event's times and free/cancelled marks and expands a bounded RRULE
    subset in the event's own zone (DAILY/WEEKLY/MONTHLY/YEARLY, INTERVAL,
    COUNT, UNTIL, BYDAY incl. monthly ordinals, BYMONTHDAY, EXDATE,
    RECURRENCE-ID overrides); any other rule counts its first instance only.
    `[calendar.connectors] ics_busy` (default on).
  - Audit (VTI-CAL-126): calendar.connector.device.open,
    calendar.connector.device.outcome and calendar.connector.address.replace,
    by connector id and provider only.
  - 0.1 compatibility: a 0.1 caller never sees an icsBusy connector, reads
    `awaitingUser` as `authorizing`, and reads the new fault classes as the
    nearest 0.1 has.
  - Divergence: there is no remove/0.2, and remove/0.1's connector cannot name
    `icsBusy`; such a connector is removed and answered in the 0.2 connector
    shape (checked against show/0.2's schema) until remove/0.2 is published.
    Recorded in the specification's divergence register.

- **vta-sdk**: Follow an HCP hold, and never read a next step as a result ([#2960](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2960))

* feat(vta-sdk): follow an HCP hold, and never read a next step as a result

  H0 "held replies in vta-sdk" (hcp-plan.md §3.4):

  - Every `hcp/*` request carries a `threadId`: a request starts its own
    (`threadId` = its `id`), and a resubmission continues the caller's thread as
    a new document with a fresh `id` (SPEC §8.4, §8.6). The provider keys a held
    grant request by (`threadId`, `issuer`) and refuses one without a thread.
    Other families are unchanged; several read a present `threadId` as a
    continuation. A `#response` (a notice acknowledgement) starts no thread.
  - A `trust-task-next-step` is never returned as a result. Every dispatch that
    receives one answers the new `VtaError::NextStep` (`vta_sdk::next_step`),
    instead of handing back `{continuation, expects}` to deserialise as the
    response. `VtaError` is `#[non_exhaustive]`, so the variant is additive.
  - `VtaClient::dispatch_trust_task_held` and `hcp_grants_request` follow a hold:
    while the next step asks for the same request again (`continuation:
    resubmit`, `expects` naming it), wait its `hint.retryAfter` — read only as
    `hcp/grants/request/0.1#next-step-hint` defines it, else ignored — and
    resubmit on the same thread, under a `HoldPolicy` (15 minutes by default).
    `proceed`, a next step expecting another task, or a hold past `max_wait` is
    returned as `NextStep`. The loop owns resubmission only: a fault inside it is
    returned at once, retrying stays `idempotent`'s.
  - Typed client methods for every served task on the generated types:
    `hcp_entries_{query,create}`, `hcp_grants_revoke`, `hcp_audit_read`,
    `hcp_disclosures_summary`, `hcp_directives_set`.

- **hcp**: Serve the H1 context plane: entries get/revise/withdraw, grants read-own/relinquish, shares/report ([#2963](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2963))

The VTA now serves six more hcp/* 0.1 tasks behind the `hcp` feature, all
  sent by the agent client under its grant token over TSP or DIDComm, admitted
  like hcp/entries/query on the zero-authority hook (hcp-plan.md §3.4, H1).

  - Pins hcp/entries/{get,revise,withdraw}, hcp/grants/{read-own,relinquish}
    and hcp/shares/report 0.1 in vti-specs-hcp.
  - hcp/entries/get (HCP 5.2.2): one entry the client was disclosed under the
    same grant, by its `ref`, any version it has; `minimization.method` `none`;
    the directives as a list; `context.read` recorded first. A ref never given
    under the grant, a withdrawn entry, a version it lacks, or a purpose the
    entry's `permittedPurposes` exclude answer the one permissionDenied.
  - hcp/entries/revise (HCP 5.1, 5.2.4): needs `write` on every category of the
    entry; a compare-and-set writes `expectedVersion + 1` and keeps the
    replaced version whole (entry version history in hcp_entries,
    `version:<id>\0<n>`); a stale `expectedVersion` is hcp:versionConflict
    after the authorization checks and changes nothing; schema, subject and
    classification never change; the create write rules hold
    (person-declared only); `context.revised` carries the version and reason.
  - hcp/entries/withdraw (HCP 5.2.5, question 10): the entry becomes
    `deleted`, never hard-deleted; a repeat succeeds and is audited again; a
    withdrawn entry is never queried, got or revised again.
  - hcp/grants/read-own (HCP 5.2.6, question 18): the client's own grant and
    the directives that apply to it.
  - hcp/grants/relinquish (HCP 5.2.7): tombstones only the token's own grant
    (another grantId is permissionDenied), records one grant.revoked best
    effort, sends no notice; on UNCONDITIONED_URIS beside grants/revoke.
  - hcp/shares/report (HCP 5.2.8): `context.shared` recorded with `permitted`
    either way; a share no `onwardSharing` detail allowed (purpose, domains,
    notTo, every entry disclosed and active) is then permissionDenied.
  - Every caller holds a Context Client's token (the VTA issues no Management
    Client token yet), so `entryId` is permissionDenied (question 6).

  BREAKING CHANGE (vta-hcp): `HcpEventKind` gains `ContextRevised` and
  `ContextWithdrawn`, so `HcpEventKind::ALL` is now `[Self; 9]`, and
  `EntryRecord` gains `status` and `version_recorded_at` (serde defaults, so
  stored rows read unchanged). The new `HcpProvider` methods have defaults.

  Divergences recorded in hcp.md §12: a relinquishment from the agent, which
  has no standing, stays bounded by the budget for senders without standing
  (VTI-TRN-029), so it can be refused `unavailable` when throttled, against
  hcp/grants/relinquish's MUST NOT; the Management Client's `entryId` path
  waits on management tokens (H0). The HTTP carriage waits on A10.

- **hcp**: Serve hcp/directives/set (A7) ([#2956](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2956))

The VTA now serves hcp/directives/set/0.1 behind the `hcp` feature, pulled
  forward from V1 so Keyring can set "Answers on" against a real VTA.

  - Pins hcp/directives/set 0.1 in vti-specs-hcp.
  - vta-hcp: `directives::set` stores the directive the Management Client
    sets for the person (HCP 6.4). The provider sets `directiveId`, `setBy`
    (`context-subject`) and `createdAt`. Absent `categories` and `operators`
    stay absent. `directive.set` is recorded before the directive is stored,
    failing closed (VTI-AUD-003, HCP 8.4), with `directiveId`, `action`,
    `effect`, `categories`, `operators` and `setBy`, never the `text`
    (VTI-AUD-005); hcp/audit/read shows it.
  - Every hcp/entries/query result carries, as a list, each directive whose
    operators match the client's Client Operator (a DNS domain by host or
    subdomain, anything else exactly, as for standing rules, HCP 6.3) and
    whose categories include a disclosed entry's category, either absent
    meaning every (HCP 6.4, 5.2.1).
  - `HcpProvider::set_directive` has a default implementation, so adding it
    breaks no other implementation; `HcpStores::directives()` keeps its
    signature and `all_directives()` lists them.
  - Spine: governance like hcp/grants/revoke (the enrolled admin DID, no
    `accessToken`, HCP 6.1.9); a dispatch entry under the feature, the
    token-carrying list, the `directive.set` refusal event, a `Keyed`
    retry-safety row, a conformance witness, HCP_URIS, and the MCP guard
    census count.
  - Docs: hcp-plan.md, hcp-tasks.md (A7 done), hcp.md, the CLAUDE.md files.



### Fixed

- **vta**: Connectors remove answers at 0.2 ([#2978](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2978))

`vta/calendar/connectors/remove` had only a 0.1, whose connector cannot
  name the `icsBusy` provider, so #2972 removed such a connector and
  answered it in the 0.2 shape, a recorded divergence (VTI-CAL-116, 123).
  tt-tf #1469 published remove/0.2 on the 0.2 shapes.

  - Pin and serve remove/0.2, answered in the 0.2 connector shape; it also
    closes an open device authorization at once (VTI-CAL-122).
  - remove/0.1 stays served (the browser extension sends it) and answers an
    `icsBusy` connector notFound, as show/0.1 does, instead of a shape its
    schema cannot describe.
  - pnm sends remove/0.2, and no longer tells the user an `icsBusy`
    connector's calendar is deleted or its grant revoked.
  - Retry class, dispatch, conformance witness, tests and docs.

- **vta-sdk**: Reopen a TSP socket each time it closes before the reply ([#2976](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2976))


## [0.98.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.97.0...vta-sdk-v0.98.0) — 2026-12-01


### Added

- **vta**: Calendar connectors — Google and CalDAV (VTI-CAL-100 – 118) ([#2949](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2949))

A principal's calendar at Google or a CalDAV server (iCloud, Fastmail,
  Nextcloud) that the VTA writes events into and reads busy time back from,
  over vta/calendar/connectors/{create,authorize/complete,list,show,update,remove}/0.1.
  The connection lives in the VTA; a client only starts the grant and relays the code.

  - Grant: PKCE S256, a 256-bit single-use state kept as its digest, 10 minutes;
    the client's loopback or registered redirect (VTI-CAL-101, 102).
  - Credentials wrapped under the imported-secret KEK in external_secrets,
    excluded from backups; a restored connector reports reauthorizationRequired.
    CalDAV passwords arrive only as the additive SealedPayloadV1::CalendarCredential
    (VTI-CAL-106). Nothing answers, logs or audits a credential or the account.
  - Writes only into a calendar the VTA created; off / busy / titles per context
    and community; per-connector UIDs; a diff outbox driven by the calendar
    sweeper with backoff (VTI-CAL-103, 104, 108, 109).
  - Busy pull through Google freeBusy or CalDAV free-busy-query, falling back to
    a calendar-query reading only times (VTI-CAL-110 - 113).
  - Remove deletes the calendar, revokes the grant, forgets (VTI-CAL-116); limit 8
    (VTI-CAL-115). Provider fetches use the foreign-fetch client only.
  - pnm calendar connectors {create,complete,list,show,update,remove} with a
    loopback redirect listener; MCP guard rows; docs with operator OAuth
    registration and the egress allowlist.

  Microsoft Graph is not yet implemented: create answers providerUnavailable
  (VTI-CAL-105 stays open).

- **vta**: Find a time with contacts across communities (VTI-PEV-050 – 063) ([#2934](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2934))

A scheduling poll a person holds, served at the host's VTA and the
  invitee's (dtgwg-vti-spec #172, trust-tasks #1448).

  Host (`vta/findtime/{create,show,list,close,delete}/0.1`): a request
  is held in the host persona's context with 2 - 30 times, at most 64
  invitees (contacts of the host only, each once, never the host) and a
  voters setting fixed when made. Each invitee's `findTime` notification
  (VTI-NTF-078) is recorded before it is sent; `findtime::settle` is the
  only sender, signed and sent as the host, run on every change and by
  the calendar sweeper each minute. Closing takes no further answer and
  withdraws every notification; a chosen time makes a draft event that
  invites nobody (VTI-PEV-056). A request past `closesAt` is closed, and
  answers are deleted 30 days after closing, keeping the counts
  (VTI-PEV-057). The host sees answers under `visible` and `hostsOnly`,
  counts only under `hidden`, never who gave one (VTI-PEV-055).

  Invitees' `invitee/{show,answer}` reach the host's VTA only through
  its collection for the host persona: VTI-NTF-087's exception, extended
  to this family (VTI-PEV-052), answered only for an invitee the request
  names and charged to the budget for senders without standing. An
  invitee sees others' answers only under `visible`, by display name;
  who answered is told to that invitee alone, and an agent's answer after
  the invitee's own is `inviteeAnswered` (VTI-PEV-053, 054).

  Invitee (`invited/{list,show,answer}`, `settings/{set,show}`): the VTA
  learns of a request only from a held `findTime` notification, reads and
  answers it as the invited identifier, and - where the principal chose
  so for that host - answers each time from the calendar as a community's
  poll is answered (VTI-CAL-064), one word per time, stopping for good
  once the principal answers or the request closes (VTI-PEV-060 - 063).

- **vta**: Move a VTA — in-process export from an embedded VTA, and a move import ([#2901](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2901))

* feat(vta): move a VTA — in-process export from an embedded VTA, and a move import

  - EmbeddedVta::export_backup: the host application exports the running
    embedded VTA in-process (no transport, so the hop-by-hop refusal does not
    apply; the host is its operator, as the vta binary's offline commands).
  - A move import: finalize-import ext["org.openvtc"].move (implies
    replaceIdentity). The source is retired and this VTA holds the same keys,
    so hosted-DID registrations stay attached instead of being detached as a
    disaster-recovery copy's are. StageMeta and RestoreProvenance record
    moved. vta-sdk IdentityChange {Keep, Replace, Move} with
    backup_import_with_identity / backup_finalize_import_with_identity (the
    bool methods delegate). pnm backup import --move.

- **vtc**: An anonymous feedback form shows its verification key (VTI-EVT-313) ([#2919](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2919))

* feat(vtc): an anonymous feedback form shows its verification key (VTI-EVT-313)

  feedback/show/0.2 (tt-tf #1447) shows, in an anonymous form's anonymity
  and to every reader, the community's verification key for class
  credentials and its deployment label - read from the same issuer
  vtc/events/classes/show answers from - beside the form's identity, class
  and floor. A respondent's agent then enrols for the form's class and
  attests under it with nothing else, so a guest or a persona needs no
  credential of the period to learn the key.

  - Pin and serve feedback/show 0.2 beside 0.1; 0.1 is still answered,
    without the key, for the console and portal that send it.
  - The eventFeedback notification opens a form with show/0.2
    (vta_sdk::notifications::EVENT_FEEDBACK_OPEN_WITH).
  - Conformance witness for show 0.2; test
    vti_evt_313_an_anonymous_form_shows_its_verification_key enrols for the
    form's class from what 0.2 shows alone.

- **vtc**: Console and portal screens for feedback forms and event programmes ([#2916](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2916))

The console gains a Feedback tab (make a form with rating, text, choice
  and yes/no questions, its mode fixed once made; its state; close it;
  results rendered exactly as answered, withheld under hostsOnly and
  anonymous until close — VTI-EVT-290 – 299), a Programme tab (sessions
  within the event's span with track, place, seats and a resource
  booking; speakers asked and shown as asked or accepted; seat counts,
  holders on a visible roster only — VTI-EVT-300 – 310), and a Speaking
  page for the requests to speak made to the identifier it signs as,
  accepted under a name or declined (VTI-EVT-305).

  The portal shows an event's programme (accepted speakers only), lets a
  registrant going by membership reserve or release a seat (VTI-EVT-308),
  and answers an identified or hosts-only feedback form (VTI-EVT-294). An
  anonymous form and an anonymous event's seats are the member's agent's
  (VTI-EVT-295, 309); a speaker answers from the console or their agent.

  vta-sdk gains OpenAPI wrappers for the 17 tasks the screens send;
  openapi.json and wire.ts are regenerated; every task the screens send is
  in trust_task_manifest's SPINE_DOCUMENT_TYPES, and the two new paged
  reads are in the list-limit census.

- Anonymous feedback answers and anonymous seats through the member's VTA (VTI-EVT-295, 309, VTI-CAL-083) ([#2917](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2917))

* feat: anonymous seats through the member's VTA (VTI-EVT-309)

  On an event whose roster is anonymous a registrant reserves and releases
  a seat in a session by a fresh attestation whose tag the registration
  holds, in a document signed by a key made for it alone.

  - vtc-service serves vtc/events/sessions/seats/anonymous/{reserve,release}
    0.1 (vetting-pcs, [events] anonymous): the attestation checked before
    any registration is read, a key the community knows refused
    signerKnown, then the same seat rules the identified task uses, now
    one shared hold_seat. The hosts see a count, never which registration
    holds a seat; the tag is never shown or audited (VTI-EVT-310, 311).
  - vta-service's vta/pcs/member/attest/0.2 makes seatReserve and
    seatRelease: the payload names the session, never the event, bound
    to the seat operation, the document id and a one-time key.
  - vtc-mcp names the attest 0.2 -> vtc_send_signed path for both.
  - Census: 20 error-code witnesses and 2 conformance witnesses.

- **vtc**: Console and portal screens for bookable resources ([#2913](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2913))

The console and the member portal now manage and book the community's
  resources (VTI-RES-001 – 063).

  - Console, `/events/resources` (plugins/resources.tsx over
    lib/resources.ts): a manager makes, changes and retires a resource —
    kind, use, capacity, place, windows, buffers, lengths, step, notice,
    horizon and tiers; sees, copies and rotates its guest link (VTI-RES-013,
    014); reads its bookings, approving or declining those waiting
    (VTI-RES-022) and cancelling others. On an event's Details tab its host
    books a resource for the event and releases it (VTI-RES-020), with the
    community's refusals shown as it words them.
  - Member portal, `#/resources` and `#/resources/<resourceId>`
    (members/Resources.tsx): the resources the member may book standalone,
    free times for a chosen length, booking one (VTI-RES-023), and the
    member's own bookings with cancelling (VTI-RES-024).
  - vta-sdk: `Resources*` OpenAPI wrappers for the ten tasks; the VTC's
    openapi.json and the console's wire.ts regenerated.
  - Every task the console or portal sends is listed in
    trust_task_manifest::SPINE_DOCUMENT_TYPES.

- Event feedback forms (VTI-EVT-290 – 299) ([#2911](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2911))

Feedback forms after an event, at the community (vtc/events/feedback/* 0.1,
  VTI-EVT-290 – 299, VTI-NTF-076).

  - A form's respondents are the parties with a recorded check-in for what it
    is for (VTI-EVT-291): a member by directory entry, a persona, guest or
    partner's member by the identifier they registered as, and on an
    anonymous event the registration's tag. One answer each, changeable and
    withdrawable while the form is open.
  - The mode is fixed when the form is made (VTI-EVT-292): identified,
    hostsOnly (the respondent held only as the answer's key, never shown or
    audited) or anonymous; absent, anonymous where [events] anonymous is on
    in a vetting-pcs build, else hostsOnly.
  - A form opens when its event or occurrence ends and closes when its hosts
    close it or at closesAt, at most 30 days later (VTI-EVT-293). Opening is
    done only by feedback::ensure_opened, from every handler and the events
    sweeper, which also records and is the one sender of the eventFeedback
    notification (VTI-NTF-076): community, form id and opening task, nothing
    else; lapsed on answer or closesAt, withdrawn on close or when the
    check-in goes first; none on an anonymous event.
  - Results to hosts alone, withheld under hostsOnly and anonymous until
    closed, text answers ordered by digest, respondents only when identified
    (VTI-EVT-297). Answers, issuance records and notices are deleted on the
    retention schedule, counts kept (VTI-EVT-298). Audit by the form's
    reference alone, the community as actor unless identified (VTI-EVT-299).
  - Anonymous forms (vetting-pcs, experimental): the form's own PCS identity
    and class feedback/<formId> (VTI-EVT-295), opened only at the floor of
    check-ins (VTI-EVT-296); enrol issues the form's credential blind once
    per respondent - signed as the check-in's identifier, or on an anonymous
    event by an attestation whose tag a checked-in registration holds;
    anonymous/answer verifies an attestation to the form's identity under
    its class, by a key made for that document alone, held by tag.

- **vta**: The personal agenda (VTI-CAL-080 – 084) ([#2914](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2914))

The principal's personal agenda: sessions (VTI-EVT-300) of events they
  are going to, held by this VTA alone and never sent anywhere
  (vta/calendar/agenda/{add,remove,list}/0.1, operations::agenda).

  - add reads the session from its community with
    vtc/events/sessions/show/0.1 as the membership identifier the calendar
    reads it as (VTI-CAL-081), only for an event the principal is going to
    (notGoing); a repeat answers the item unchanged.
  - A seat only where the principal asks and the session has seats
    (noSeats): reserved and released with vtc/events/sessions/seats/*,
    signed as the same identifier (VTI-CAL-083). A community's refusal is
    communityRefused with its code in details.code and keeps nothing.
    Seats are audited by the session's reference; the agenda never is
    (VTI-CAL-084).
  - vta/calendar/list/0.4: each item a mine session entry for the
    session's own time, carrying its event, reminded of as the event is
    before the session's start, adding no busy time and never overlapping
    its own event (VTI-CAL-082). 0.1 and 0.3 leave it out; pnm moves to
    0.4 and VtaClient gains calendar_list_v0_4. Each sync pass reads the
    agenda's sessions again, showing cancellations and lost seats.

  Not yet: an anonymous event's seats (the attested seatReserve /
  seatRelease of vta/pcs/member/attest 0.2), and sessions of a persona's
  registration, which the calendar does not read.

- **vtc**: Event sessions, speakers and seats (VTI-EVT-300 – 312) ([#2912](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2912))

An event may now be a programme: sessions held as child records of one
  event, the parties asked to speak at them, and the seats of a session
  whose room is limited (community_events::sessions, the
  vtc/events/sessions/* and vtc/events/speakers/* 0.1 tasks).

  - Sessions are minute offsets from the event's start and a duration,
    so they move with the event; vtc/events/update refuses a when that
    leaves one past the end (sessionOutsideEvent) and making an event with
    sessions a series (recurrenceInvalid). A series takes none; an event
    holds at most 200. Registration, tickets, check-in and attendance stay
    the event's (VTI-EVT-301).
  - A session may name an accepted resource booking held for its event as
    its room (no two overlapping sessions in one booking, never more seats
    than the room) and the event's own attachments (VTI-EVT-304). A change
    of time, place or access raises a published event's sequence; removing
    a published event's session cancels it and releases its seats.
  - Access details reach a registrant going (holding a seat where the
    session has seats) and accepted speakers, from the event's revealAt;
    the booking only the hosts (VTI-EVT-302).
  - Speakers are named only after accepting by a request signed as the
    identifier the hosts named - a membership, persona or guest DID, never
    a host's act or the portal key. The eventSpeaker notification
    (VTI-NTF-077) is recorded before it is sent, withdrawn when the hosts
    end the request or the session goes, and lapses on the party's own
    answer (sessions::notices, one sender on the events sweeper).
  - Seats are reserved under the events write lock and released by
    put_registration the moment a registration stops being going. Who holds
    one follows the roster setting (VTI-EVT-310). The anonymous seat tasks
    are not served yet: an anonymous event's seat requests answer
    anonymousEvent.
  - Audit by the session's reference only (VTI-EVT-311); nothing records
    who read the programme (VTI-EVT-312).

  vta-sdk gains KIND_EVENT_SPEAKER (recognised, never relayed). vtc-mcp
  labels the families and refuses speakers/accept|decline under a portal
  key with the signer path; the guard classifies reserve as mutating.

- **vta**: Anonymous board attestations and answering a person's invitation (VTI-EVT-253, VTI-PEV-032 – 036) ([#2909](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2909))

Closes two end-to-end gaps: a member could not post anonymously to an
  anonymous event's board, and nobody could answer an invitation to an
  event a person hosts.

  Anonymous board posts (VTI-EVT-253). vta/pcs/member/attest/0.2 is
  pinned and served beside 0.1: boardPropose, boardNote and boardWithdraw
  build vtc/boards/anonymous/{propose,note,withdraw}, the payload naming
  the board and never the event, the attestation bound to the board
  operation, the document id and a key made for that one document, under
  the tag the member's registration holds. A board whose event's roster
  is not anonymous is refused notAnonymous. 0.2's feedbackAnswer is
  refused operationInvalid until it is built; 0.1 declares no board
  operation and is still served.

  Answering an invitation (VTI-PEV-032 – 036). vta/events/invited/
  {list,show,respond}/0.1: list reads the held event notifications that
  open with vta/events/invitee/show and sends nothing; show and respond
  send vta/events/invitee/{show,register,withdraw} to the host as the
  invited identifier (send_as, VTI-TRN-023), with the caller's standing
  in the context. respond keeps the signed document under the request's
  idempotencyKey (else its id) before sending and the host's reply beside
  it, so a retry resends the same document or answers from the reply.
  The reply is kept as a receipt (calendar::deposit_host_receipt, which
  vta/calendar deposit does not reach); a host refusal is hostRefused
  with the host's code in details. pnm calendar invited {list,show,respond}.

  MCP. vta-mcp gates a call by its payload too (guard::classify_call):
  invited/respond with answer withdraw is destructive, invited/show is
  mutating since the host learns it was opened, invited/list is
  read-only. vtc-mcp's refusal for vtc/boards/anonymous/* now names the
  path: vta_call vta/pcs/member/attest/0.2, then vtc_send_signed.

  The 0.2 pin waited on dtgwg-trust-tasks-tf #1443, which removed an
  if/then/else the Rust generator cannot express. enrol-request and
  enrol-accept 0.1 keep their previous lock entries; their 0.2 belongs to
  the feedback-forms work.

- Find-a-time — the member's VTA answers scheduling polls (VTI-EVT-274 – 276, VTI-CAL-062 – 066) ([#2907](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2907))

Phase 9's first item (design note decision 19), against dtgwg-vti-spec
  #156 and trust-tasks-tf #1437.

  Community (vtc-service):
  - polls/answer and polls/show move to 0.2 (0.1 no longer served; the
    console and portal were the only senders and now send 0.2).
  - An answer carries `answeredBy` (`member` when absent), held on
    PollAnswers::answered_by and told only to that member: `answeredBy` in
    the answer's response, `myAnswersBy` in polls/show. Counts and the
    `voters` setting treat both alike (VTI-EVT-275).
  - An agent's answer replaces only the agent's earlier answers, and once
    the member has answered themselves it is refused with `memberAnswered`
    for good (VTI-EVT-276, polls::may_replace).
  - community_events::poll_notices is the one sender of the new
    `schedulingPoll` notification (VTI-EVT-274, VTI-NTF-075): a row per
    member the audience admits while the poll takes answers, recorded
    before it is pushed on the durable member push, withdrawn when the poll
    closes or the member leaves its audience; a never-queued withdrawal is
    dropped. It carries only the community, the poll's identifier and
    polls/show/0.2 — no period, never relayed. Run by the events sweeper
    and kicked on poll create and close.

  VTA (vta-service):
  - vta/calendar/polls/settings/set and show 0.1: the principal's choice,
    per community, to let the VTA answer that community's polls — off until
    made, `syncOff` without sync, `contextUnknown` for an `alsoCount`
    context the VTA does not hold or the caller has no standing in, audited
    (VTI-CAL-062, VTI-CAL-071).
  - operations::poll_answering::settle, after each sync pass (the one retry
    owner) and when the choice is turned on: learns of a poll only from a
    held `schedulingPoll` notification addressed to the membership
    identifier (VTI-CAL-063), reads it with polls/show/0.2 and answers with
    polls/answer/0.2, `answeredBy: agent`, both signed as that identifier.
    answers_for is VTI-CAL-064 (going / hosted -> no; maybe / pending /
    waitlisted -> ifNeedBe; else yes; notified-only, cancelled and action
    items never count); only one answer per time leaves the VTA
    (VTI-CAL-066). A poll is given up for good on `myAnswersBy: member`,
    `memberAnswered`, a closed poll or notFound.
  - The context purge takes the choices and per-poll records with it.

  SDK and CLI:
  - vta_sdk::notifications::KIND_SCHEDULING_POLL (recognised, never
    relayed), the two settings task constants, retry_safety rows,
    VtaClient::calendar_polls_settings_{set,show}, OpenAPI wrappers moved
    to polls 0.2.
  - pnm calendar polls show|set.

- **vtc**: Team-page invitees are notified (VTI-BKG-068, VTI-NTF-069) ([#2894](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2894))

A team booking page's invitee is told by a `bookingHost` notification, and no other way
  (dtgwg-vti-spec #154, tt-tf #1435): on `pages/create` naming them and on `pages/update`
  `invite`. It names the community (`heldBy`), the page's identifier and
  `vtc/booking/pages/show/0.2` (`openWith`), with the invitee's membership identifier as
  audience; it states no period, is never relayed, and carries nothing else of the page
  (VTI-NTF-003).

  It is withdrawn (a higher revision, `withdrawn`, to the same party) when the owner removes the
  invitee before they accept (`removeHosts`), the page is deleted, or the invitee stops being an
  active member before accepting (departure, or found not active by the sender). It lapses -
  nothing withdrawn - on `hosts/accept` and `hosts/leave`.

  Remote first, one sender: each invitation's notice is a row (`bknote:<page>:<entry>:<id>` in
  the events keyspace) written before anything is sent; `booking::notices::settle`, run by the
  events sweeper and kicked on each change, is the only sender, through the durable member push
  (`notifications::push_signed`, R1.1). A withdrawal of a revision never queued is dropped:
  nothing was told.

- **vta**: Hosted events, hosts' events and action items in the calendar (VTI-CAL-024, 025, VTI-PEV-030) ([#2892](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2892))

`vta/calendar/list/0.3` is served beside 0.1. It carries what 0.1 cannot
  state, and a 0.1 answer leaves those entries out rather than misname them
  (0.3 spec, "Changes from 0.1 to 0.2"):

  - Events the principal hosts (VTI-CAL-025): each published one is a
    `mine` entry of the host's context, as the VTA holds it, named by
    `host` and marked `hosting`, never with access details, with reminders
    computed from its suggested reminders — and fired by the reminder pass,
    which keeps what has fired per hosted event (`hfired:`).
  - Events a person invited the principal to (VTI-PEV-030): for each held
    `event` notification that opens with vta/events/invitee/show, the sync
    pass reads the host with vta/events/invitee/mine/list, signed as the
    invited identifier and sent as it. New `send_as_and_wait`: over HTTPS
    the reply comes back on the request; over TSP/DIDComm it comes back to
    the identifier, so it is received only where this VTA collects for it —
    the collector hands a reply to its waiter (`pending_replies`) before it
    could be dispatched as a request; otherwise nothing is sent. Answers
    are held as entries named by `host`. A notified entry from a host is
    named by `host` too.
  - Action items (VTI-CAL-024): the sync pass reads each community with
    vtc/events/meeting/actions/list (`assignedToMe`) as the membership
    identifier, only where the context's reading is on, and holds the items
    with a due date (`act:`), replacing what was held for that community.
    Each is a `mine` entry at its due date, held by its community, naming
    its meeting, never reminded.

- **vtc**: Team booking pages (VTI-BKG-060 – 067) ([#2893](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2893))

A booking page can now be a team page: its owner names up to seven other
  active members to host it with them, and a mode fixed when the page is
  created (tt-tf #1434, dtgwg-vti-spec #152).

  - A member hosts only by their own acceptance, signed as their membership
    identifier (`vtc/booking/pages/hosts/accept/0.1`). Until then nothing is
    offered or booked for them, no busy time is taken from their agent, and no
    booker sees them (VTI-BKG-061). A host or invitee leaves with
    `pages/hosts/leave/0.1`; the owner cannot, and deletes the page instead.
  - Each accepted host is free for a slot by their own buffers, events and
    busy time alone (VTI-BKG-062, 065). A `roundRobin` page offers a slot where
    one host is free, and the community picks the host: fewest bookings on the
    page not yet started, then the earliest acceptance, the owner first
    (VTI-BKG-063). A reschedule keeps the host where they are free. A
    `collective` page needs and books every accepted host (VTI-BKG-064).
  - A booking's hosts are the hosts it books and the owner. Each holds a
    `going` registration, so the booking reaches their agent, and each may
    read and cancel it; a team page's other hosts may not (VTI-BKG-067).
  - A host who leaves, is removed (`pages/update` `removeHosts`) or leaves the
    community has their busy time discarded. Their round-robin bookings that
    have not started move to another free host, keeping the event and raising
    its `sequence`, or are cancelled; they are dropped from collective
    bookings (VTI-BKG-066).
  - Only the owner changes or deletes a team page (VTI-BKG-060).

  `vtc/booking/pages/create`, `update`, `show` and `list` move to 0.2, and 0.1
  is no longer served: 0.1 is deprecated upstream. The console and portal pages
  from PR 2888, their vta-sdk OpenAPI wrappers (renamed `BookingPages*01` to
  `*02`, with `BookingPagesHosts{Accept,Leave}01` added) and the manifest and
  list-limit tests move with it. The booking `notFound` witnesses from PR 2889
  follow show and update to 0.2; the team tasks' own `notFound` codes are
  witnessed beside them.

  Inviting a member sends them no notification, because no notification kind
  carries one; the invitee finds the page with `pages/list` (`mine`).

- **vta**: Hosted-event invitations and invitee operations (VTI-PEV-010 – 031) ([#2891](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2891))

Phase 8, part 2. The VTA invites contacts of an event's host and serves
  the invitees' own operations, as the Events Hosted by a Person chapter
  and its tasks require.

  Invitations (vta/events/invitations/{send,revoke}/0.1):
  - Only to contacts of the host in its context — a contact filed as known
    by the host, or a relationship credential in that context — or nobody
    is invited (`notContact` names the rest) (VTI-PEV-010).
  - Recorded before anything is sent (VTI-PEV-011), with the `event`
    notification each carries. `hosted_invitations::settle` is the only
    sender: every change that may move one settles the event at once, and
    the calendar sweeper settles all of them each minute. A new revision on
    every `sequence` change, a withdrawal on cancellation or revocation
    (VTI-PEV-012); a revision is marked sent only once the first hop
    accepted it (R1.1).
  - The notification is notifications/notify/0.1, kind `event`, naming the
    host as holder, the invitee as audience, vta/events/invitee/show as the
    task that opens it and the period — nothing else (VTI-NTF-003, 064,
    068) — signed as the host with a key its document lists for
    `authentication` (VTI-NTF-006, 021), under an authority confined to the
    event's context, and sent as the host (operations::send_as).

  Registrations (vta/events/registrations/{list,decide}/0.1) for the
  principal's client, and the invitees' own operations
  (vta/events/invitee/{show,register,withdraw,access/show,mine/list}/0.1):
  - An invitee operation reaches the VTA only through its collection for
    the host — VTI-NTF-087's exception (dtgwg-vti-spec #151). The collector
    binds the document's proof to the proven sender, charges it to the
    budget for senders without standing whatever the invitee's standing
    (VTI-PEV-021), and signs the answer as the host (VTI-PEV-022).
  - Accepted only from the identifier an active invitation names, for an
    event held under that host and published or cancelled; everything else
    is the task's `notFound` (VTI-PEV-020, 040). A withdrawal is accepted
    from the registrant after revocation or cancellation (VTI-PEV-023).
  - Capacity, the waitlist (moved in order), approval, guests, answers and
    the code of conduct as the community events chapter has them; a
    declined or removed registration is not re-opened (`hostDecided`).
  - Access details only to a registrant who is going, from `revealAt`; the
    roster only under `visible`, to a registrant going or maybe, by display
    name, never an identifier (VTI-PEV-024, 041).
  - vta/events/show now answers the invitations and the counts.

  Records live in the calendar keyspace (`pevinv:` / `pevreg:` under the
  event's context), purged with the context. Audit by reference only
  (VTI-PEV-043); an invitee's operations are audited by registration, never
  by the invitee's identifier.

- **vtc**: Console and portal screens for booking pages and meetings ([#2888](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2888))

The console gains a Meeting tab on a meeting (chair and secretary, agenda,
  quorum, motions opened as an election in a trusted ballot box, minutes,
  action items — VTI-EVT-255 – 268), an Attachments tab (rooms, opt-in rooms
  on a hidden roster with what entering discloses, boards, elections,
  materials — VTI-EVT-240 – 246), a Public page card (VTI-EVT-280 – 282),
  Polls (make, read, close into a draft — VTI-EVT-270 – 273) and My booking
  pages (the operator's own pages, meeting types and tiers, the guest link,
  busy-time status, bookings — VTI-BKG-001 – 053). Each is signed with the
  console key, as the community requires of these acts.

  The member portal shows a meeting read only, lists attachments and enters
  or leaves an opt-in room against the SHA-256 of the disclosure shown
  (VTI-EVT-246), lists the member's own action items and changes their status
  (VTI-EVT-266), answers a poll at #/events/polls/<id> (VTI-EVT-271), and
  books at #/book and #/book/<pageId>: open slots, booking, rescheduling and
  cancelling as a booker (VTI-BKG-030 – 052).

  The console's event page no longer offers Cancel on a booking, which the
  community refuses since VTI-BKG-050.

  The wire types come from the generated schemas: vta-sdk's openapi wrappers
  and the VTC's OpenAPI document now carry the booking, meeting, poll,
  attachment and publication tasks, and wire.ts is regenerated. The list-limit
  census covers the three new paged reads.

- **vta**: Events hosted by a person — the event lifecycle (VTI-PEV-001 – 003, 043) ([#2885](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2885))

The member's VTA holds an event for its principal outside any community, under one of
  the principal's persona identifiers (the host), in that persona's trust context:
  `vta/events/{create,update,publish,cancel,delete,list,show}/0.1`, pinned in
  vti-specs-vta and served on the Trust Task spine.

  - The host must be an identifier this VTA holds in `contextId` (`hostUnknown`).
  - Every task needs standing in the host's context; an event held where the caller has
    none is answered as one that does not exist (VTI-PEV-001), and a listing never
    carries access details or says another context holds events.
  - The community events rules, read for a person: a draft at sequence 0; time zone and
    duration checked (VTI-EVT-005, at most 31 days); the roster is visible or hidden and
    fixed at publication (VTI-PEV-002, VTI-EVT-051); a published event's sequence rises
    when its time, access or kind changes and on cancellation (VTI-EVT-006, 063).
  - Creation, publication, cancellation and deletion are audited by reference only
    (VTI-PEV-043).
  - Records live in the `calendar` keyspace (`pev:` / `pevid:`), backed up and purged
    with their context.

  Invitations (VTI-PEV-010 – 013) and the invitees' operations (VTI-PEV-020 – 031) are not
  served: the VTA does not yet send as a persona, and VTI-NTF-087 refuses every operation
  collected for a persona identifier but a notification, which leaves no lawful path for
  an invitee's operation to reach the host. Both are recorded in the specification's
  divergence register (Appendix F.5f).

- **vtc**: A booking's audience is its parties (VTI-BKG-050) ([#2884](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2884))

A booking admits only its page's host and its booker, but an event's
  audience could name only members, groups and roles, so a booking was
  answered with audience `members` — untrue to anyone reading the event.

  - Pin vtc/events/show and vtc/events/list 0.5 (trustoverip/dtgwg-trust-tasks-tf#1430)
    and serve them in place of 0.4; the console and portal send 0.5.
  - A booking's audience is stored and answered as `parties` (event_wire
    overrides any older record), and it is listed and shown to its parties
    alone; to anyone else show answers its declared `notFound`.
  - An `Event` older than _shared/0.5 cannot carry `parties`, so
    vtc/events/update, publish and cancel refuse a booking; it is
    rescheduled and cancelled with vtc/booking/bookings/* (VTI-BKG-052).
  - The console shows a booking as such instead of the event editor.

- **vtc**: A visible roster names a persona by its identifier (VTI-EVT-230) ([#2870](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2870))

`vtc/events/registrations/list` moves to 0.4 (trustoverip/dtgwg-trust-tasks-tf#1426),
  whose roster item names a registrant by exactly one of `entryId` or `registrantDid`.
  A registration made under a persona is now marked `persona` and, on a `visible`
  roster, named by its persona identifier — never the member's entry — after those
  named by `entryId`. `othersGoing` counts only partners' members and guests
  (VTI-EVT-134, VTI-EVT-153); an anonymous registration is neither named nor counted
  (VTI-EVT-213). 0.3 is no longer served; the console and portal send 0.4, and the
  portal's roster shows a persona by its identifier.

  The OpenAPI renderer in vta-sdk dropped an object's properties when a `oneOf`
  stood beside them (the roster item, and three payloads before it); it now renders
  the object and the choice together as `allOf`.

  Closes the roster half of the Appendix F.5d row for VTI-EVT-230.

- **vtc**: Anonymous and persona event registration on the PCS (VTI-EVT-212 – 218, 230 – 232) ([#2865](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2865))

* feat(vtc): anonymous and persona event registration on the PCS (VTI-EVT-212 – 218, 230 – 232)

  Serves the rest of phase 5: class credentials, anonymous registration and persona
  registration at the community, and the member's events engine at the VTA. Experimental:
  the community builds it only with `vetting-pcs` and serves it only under
  `[events] anonymous` (off by default).

- **hcp**: Wire the hcp/* tasks into the VTA spine behind the hcp feature (A8) ([#2864](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2864))

With the `hcp` feature the spine serves the six `hcp/*` 0.1 tasks through
  `AppState.hcp` (StubHcp until A3-A6) and discovery lists them; without it
  nothing changes. `hcp/grants/revoked` gets a TASK_* constant and is not
  served; its acknowledgement is dispatched to `notice_answered`.

  - The agent client (no ACL entry) is admitted only through
    `hcp::is_context_client_task` (grants/request, entries/query, the notice
    acknowledgement), after an ACL refusal, on a zero-authority claim.
  - Governance tasks and a tokenless entries/create need an unrestricted admin
    (act_scope) and ManagementAuthority::from_enrolled_admin; a governance task
    carrying a token is permissionDenied. hcp/* over REST is permissionDenied
    (new NotPermittedCause::UnboundTransport). Token-carrying requests run
    verify_grant first.
  - HcpError reaches the wire only through HcpError::refusal: declared codes
    with their declared retryable (reject_declared_as_declared), standard
    codes through the standard path. The spine's own refusals leave rows
    through vta_hcp::events (the governance reads as task.refused).
  - No token is retained: grants/request's response is never in the
    duplicate-execution record, a re-delivered copy reaches the handler and
    gets a new token for the same grant, retry_safety never keys it, and no
    schema-error log quotes a token-carrying payload. New hcp_token_census.
  - vta_call refuses hcp/* whatever its flags (guard::never_bridged), and the
    catalog omits them (hcp.md §9.4).

- **vtc**: Recurring event series and anonymous drafting (VTI-EVT-190 – 198, 210 – 217) ([#2863](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2863))

Phase 5 of community events. vtc/events create/update/publish/cancel/show/list
  move to 0.4, registrations/* and mine/list to 0.3, checkin/* and access/show to
  0.2; occurrences/update and series/split are new at 0.1. The superseded
  versions are no longer served.

  Series (VTI-EVT-190 – 198): one JSCalendar rule of the subset plus overrides
  keyed by original start, expanded on read only (at most 400 days) in the
  series' zone; one occurrence changed or cancelled without the others;
  registration for the whole series or per occurrence, fixed at publish, with
  capacity, waitlist, access details, door challenges, check-in and attendance
  per occurrence; a cancelled occurrence keeps its registrations and releases,
  admits and counts nothing; "this and following" ends the series with `until`
  and continues it as a linked series carrying registrations and hosts; a
  series' notification states only its next occurrence.

  Anonymous (VTI-EVT-210, 211, 216, 217): experimental, behind
  `[events] anonymous` (config file only, off by default). An audience that
  cannot be proven anonymously is refused first (audienceNotProvable), then the
  setting (anonymityUnavailable). Class credentials, anonymous and persona
  registration and the VTA member engine (VTI-EVT-212 – 215, 218, 230 – 232)
  are pinned but not served, so no member holds a class credential and
  publishing an anonymous event is refused anonymitySetTooSmall.



## [0.97.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.96.0...vta-sdk-v0.97.0) — 2026-11-28


### Added

- **vtc**: Community events phase 4 — event identity, guests, the door, tickets, attendance (VTI-EVT-140 – 186) ([#2856](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2856))

Pins vtc/events create/update/publish/cancel/show/list 0.3, calendars/* 0.2,
  invitations/links/create 0.2, and the new checkin/{challenge,record,list},
  tickets/show, attendance/show and guests/{register,withdraw} 0.1 (tt-tf #1413);
  the earlier versions are no longer served.

  - Event identity (VTI-EVT-140 – 145): minted from the new `vtc-event` DID
    template through the community's VTA with an `issue-tickets` authority
    credential, before the event is stored (Remote-First: noKeyHolder /
    keyHolderUnavailable store nothing); revoked on cancel and delete, renewed
    at half life.
  - Guests (VTI-EVT-150 – 154): parties who are not members, admitted only by the
    event's `guests` setting (`invited` via a link made `forGuests`, or `open`),
    held to the registration rules, never on the roster.
  - The door (VTI-EVT-160 – 166): 128-bit challenges accepted for 300 s, check-in
    over a challenge, by door staff (hosts or the new `vtc.events.checkin`
    capability at `event:<id>`), or by the registrant where the calendar's
    `selfCheckIn` allows it while the event runs.
  - Tickets (VTI-EVT-170 – 174): `EventTicketCredential` signed by the event's
    identity or the community via keys/sign-document, with a slot in the
    community's revocation list; issued and revoked by the events sweeper.
  - Attendance (VTI-EVT-180 – 186): a per-member, per-calendar monthly tally;
    `eventsAttended` (with `calendarId`, `withinDays`) for badge rules; the
    attendance badge offered as an award.
  - Console Door tab (QR code to the portal's check-in, check-in by name, live
    count), guest/ticket/identity/attendance settings; portal check-in, ticket
    and attendance views.
  - The `event` notification now opens with `vtc/events/show/0.3`.

  Recorded deviations: guests are bounded by an in-memory per-DID limiter
  (30/hour) because the VTC has no VTI-TRN-029 operation budget (VTI-EVT-154);
  the VTC does not check tickets by OpenID4VP at its own door (VTI-EVT-173).

- **vta**: The member's calendar — vta/calendar/* 0.1, sync, reminders, private feeds, receipts (VTI-CAL-001 – 071) ([#2853](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2853))

Phase 3 of the events design (docs/05-design-notes/vtc-events.md): the VTA keeps its
  principal's calendar across every trust context, per dtgwg-vti-spec#128
  (spec/10b-vta-calendar.md, VTI-CAL-001 – 071, VTI-OPS-111 – 113) and trust-tasks-tf#1409.

  - Pins the thirteen vta/calendar/*/0.1 tasks in vti-specs-vta (registry trusttasks.org).
  - `mine` entries read from each community with vtc/events/mine/list/0.2, signed as the
    context's membership identifier, HTTPS only; `notified` entries from held `event`
    notifications. Reading is per context and off until turned on (VTI-CAL-010).
  - A listing answers only for contexts with standing and never says another holds anything
    (VTI-CAL-002); overlaps marked (VTI-CAL-023).
  - Reminders: alert, else the context default; once per offset per sequence; quiet hours; a
    content-free device wake (VTI-CAL-040 – 043). One sweeper owns both retries (reminders each
    minute, reads each fifteen), selected against shutdown.
  - Private iCalendar feeds on GET /calendar/feeds/{token}: 256-bit token kept as a digest,
    uniform 404, last-read recorded, titles and times only, per-feed UIDs, coverage follows the
    creator's standing (VTI-CAL-050 – 055). A REST_EXCEPTIONS row (iCalendar subscription,
    VTI-OPS-111) on its own `calendar-feed` limiter.
  - Receipts deposited as received, verified as the issuer's, addressed to a held persona, kept
    once (VTI-CAL-030 – 032); export.
  - Audit of feeds, settings, sharing, alerts and reads, by reference only (VTI-CAL-071).
  - New keyspace `calendar` (backed up, purged on context deletion — `Keyspaces` gains a
    `calendar` field: breaking for vta-keyspaces); `Limiter::CalendarFeed`.
  - `VtaClient::calendar_*`; `pnm calendar list|sync|settings|alerts|feeds|export`, with refusals
    that print the fixing command.
  - MCP guard verbs: `export` read, `sync` mutating, `clear` destructive.

  Not met, recorded as divergences:
  - VTI-CAL-041: the event's own suggested reminders, and places in a `titlesAndPlaces` feed —
    `EventRef` from mine/list carries neither and VTI-CAL-011/021 forbid reading the event
    otherwise. Resolution: an EventRef carrying suggestedReminderMinutes and placeSummary.
  - VTI-CAL-060/061: busy/share records the choice; sending busy blocks needs the booking
    page's busy/put task (phase 7).
  - Reminders reach only devices with an ACL wake channel; others see them at their next read.



## [0.96.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.95.0...vta-sdk-v0.96.0) — 2026-11-28


### Added

- **vtc**: Events publish/cancel 0.2, partner withdrawal, invitation revoke ([#2850](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2850))

Closes the three phase-2 gaps the divergence register records
  (dtgwg-vti-spec Appendix F.5b), served from trust-tasks-tf #1407:

  - vtc/events/publish/0.2 and cancel/0.2 answer the 0.2 Event, with its
    invitation mode, members-may-invite and partners (VTI-EVT-100, 130);
    0.1 is no longer served.
  - registrations/withdraw/0.2 accepts a partner member's presentation,
    verified before the event is looked up, as register does (VTI-EVT-037,
    135).
  - vtc/events/invitations/revoke/0.1: a host revokes an invitation; it
    stops widening the audience, the events sweeper withdraws its
    notification, a registration stands, and the kept record stops the
    invitation mode inviting them again (VTI-EVT-103). Console: Revoke.

  withdraw/0.2's in-place bundle change taken with trust-tasks update.

- **vtc**: Community events phase 2 — invitations, links, opt-outs, announcements, partners, the event notification ([#2846](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2846))

Implements VTI-EVT-100 – 135 and the `event` notification kind (VTI-NTF-064 – 067).

  - Pins vtc/events/{create,update,show,list,mine/list,registrations/*} at 0.2 (0.1 no longer
    served) and the new 0.1 tasks invitations/{send,list,respond}, invitations/links/{create,
    revoke,redeem}, optouts/{set,list}, announcements/{send,list}.
  - Invitations: one per member per event carrying the member's answer (going/maybe register,
    decline registers nothing); audience invitations under `invite: notify|expect` by the events
    sweeper; host and member invitations widen who may see the event; links with 256-bit codes
    kept only as their SHA-256 digest, answered once and not recorded for redelivery, every
    failure `linkInvalid`; opt-outs per event and per calendar.
  - The `event` notification: the notice row first, the events sweeper its only sender through
    the durable member push; a revision per sequence change, a withdrawal on cancel, revocation or
    leaving the audience; the invitee re-checked before each offering revision; membership,
    directory and group changes kick the sweeper. `vta_sdk::notifications::KIND_EVENT`.
  - Announcements: no sequence change, never in a notification, per-event daily limit.
  - Partners: audience.partners checked (partnerInvalid); a partner's member's presentation is
    verified before the event is looked up (elections::presentation, now built without `voting`);
    partner registrants keyed by DID and counted as othersGoing, never on the roster.
  - Console: invite mode, members-may-invite and partners in the editor; an Invitations tab
    (invitations, invite, links shown once, announcements). Portal: an Invitations tab, opt-outs,
    announcements on the event page, `#/events/join/<code>`.

  Known gaps against the specification, reported for the divergence register: publish/0.1 and
  cancel/0.1 answer the event without invite, membersMayInvite and audience.partners (no 0.2
  versions exist); a partner's member cannot withdraw (withdraw/0.2 carries no presentation,
  VTI-EVT-037/135); a host cannot revoke an invitation (VTI-EVT-103, no task).

- **vtc**: Community events in the console and the member portal ([#2844](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2844))

The pages over vtc/events/* 0.1.

  Console (Governance -> Events, plugins/events.tsx over lib/events.ts,
  vtc.events.manage at any qualifier): every event the viewer runs,
  filtered by calendar, status and range; calendars (make, change,
  archive, group calendars); the editor (IANA zone, all-day, place
  summary and released access details, audience by members, groups or
  badges, or roles with an optional rule, registration mode, capacity,
  waitlist, plus-ones, window, questions, code of conduct, accessibility,
  the roster setting offered on a draft and fixed after publishing,
  count, listing, suggested reminders); publish, cancel with a reason,
  delete a draft; registrations (approve, decline, remove); hosts
  (appoint, remove). Console key only (VTI-EVT-095).

  Portal (#/events, members/Events.tsx over members/events-api.ts):
  Upcoming / Mine / Month with calendar chips; times in the viewer's zone
  with the event's beside it; one event with register (going or maybe,
  guests, answers, code of conduct), change and withdraw, where it
  happens once going (notYet handled), the roster on visible rosters
  only, Add to calendar (.ics built in the browser), Report. Home tile
  and attention lines. Portal key only.



### Build & CI

- Trust-tasks 0.43, trust-tasks-build 0.3.0, affinidi-messaging-sdk 0.52, mediator 0.57 ([#2849](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2849))

* build!: trust-tasks 0.43, trust-tasks-build 0.3.0, affinidi-messaging-sdk 0.52, mediator 0.57

  Moves the workspace to trust-tasks-rs / -capability-client / -https /
  -didcomm / -tsp 0.43 and trust-tasks-build 0.3.0, the first releases
  carrying the hcp/* Trust Task suite (HCP V0 needs them; hcp-plan.md §5),
  with affinidi-tdk 0.51 / affinidi-messaging-sdk 0.52 and the mediator 0.57
  crates in lockstep, so the graph keeps one trust-tasks-rs.

  trust-tasks-build 0.3.0 keeps member presence in generated payload types
  (trust-tasks-tf #1385): an optional array or object is now Option<_> and an
  optional nullable member Option<Option<_>>. Every reader keeps its previous
  meaning (an absent array is read as the empty one was, and null as absent).
  Three silent changes the compiler did not flag are handled:

  - A builder given an empty Vec now sends `[]` where the member used to be
    left out. The senders that can be empty leave it out again: the mobile
    engine's and the SDK's auth `scope`, WebAuthn `clientExtensionResults`,
    and the invitation `offer` of a `message` delivery.
  - `.iter()` over a member that became Option<Vec<_>> yields the whole Vec
    once when the closure is generic. rooms/owner/revoke read its withdrawals
    this way and refused every one ("a withdrawal of no known kind"); it now
    flattens.
  - A typed consume validates the payload as received (trust-tasks-tf #1398):
    a forbidden `null` on an optional member is refused malformedRequest.

  Two readers still treat `null` as absent where the specification makes it
  clear the value (vtc/members/update `label`, persona/binding/set
  `profileId`); fixing them is a behaviour change, left to its own PR.

  Cargo.lock stays on the published 0.41 graph: it is regenerated once
  affinidi-tdk-rs publishes messaging-sdk 0.52 / affinidi-tdk 0.51 and the
  mediator publishes 0.57.



## [0.95.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.94.2...vta-sdk-v0.95.0) — 2026-11-27


### Added

- **vtc**: Vtc/directory/query/0.2 answers the member's entry ([#2827](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2827))

* feat(vtc): vtc/directory/query/0.2 answers the member's entry

  The portal names a room's authors by DID with vtc/directory/query, but every
  other directory read is addressed by entry: the member's picture
  (images/get), their entry with shared groups (entries/show), and their card
  page. Without the entry it could name an author but not show their picture
  or open their card.

  query/0.2 (dtgwg-trust-tasks-tf #1383) is served beside 0.1 by the same
  authority — any entry, or the member portal's delegated key as its member —
  and answers `entryId`, the member's directory entry
  (`directory::read::QueryAnswer`). It is answered only where 0.1 answers at
  all: where the projection shows the caller the member's DID, to the member,
  or to an administrator; everyone else gets the same notFound as no member,
  with no entry. 0.1 is unchanged.

  Pinned from a local build of the spec PR; re-pin from trusttasks.org once it
  publishes.

- **vtc**: Administrators set a community room's record members — replies and reactions ([#2824](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2824))

* feat(vtc): administrators set a community room's record members — replies and reactions

  A community-owned room's profile was written with its label and description
  only, so a room meant as a conversation started with replies and reactions
  off, and turning them on took a member holding `curate`. The community holds
  `admin` in every room it owns; its administrators now set them.

  Serves vtc/rooms/community create/0.6, update/0.5 and get/0.6 beside the
  earlier versions (trustoverip/dtgwg-trust-tasks-tf#1373):

  - create/0.6 `recordMembers` is written into the profile with the label and
    description (item 12), echoed and audited; absent is none.
  - update/0.5 `recordMembers` (the whole set) or `removeRecordMembers`; a set
    compares as a set, and a record-members-only change re-writes the profile.
    Neither given, the read-back's set is carried over as before.
  - get/0.6 answers what the profile listed at the community's last write —
    never a pending request's set (item 6).
  - `rooms::community_profile` keeps a requested set in a new
    `RecordMembersRecord` (`room-record-members:<room>`) until a write carries
    it; a set requested while a write is in flight keeps the room pending.
    Unknown values are never refused.

  The console's room form gains a "Replies and reactions" box beside Watch
  signals: ticked on create (sends kind, inReplyTo, writtenAt), shown and
  editable on a room's page, sent on edit only when it changed and keeping any
  other member a curator listed, with a note about members on an older reader.
  `cnm rooms create|update` take `--replies-and-reactions`, `--record-member`
  and (update) `--no-record-members`; `cnm rooms get` prints them.

- **vtc**: The portal names a room's authors as the member directory shows them ([#2822](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2822))

In a room used for chat, an author the wallet's reading gives no name was
  shown by the last segment of their did:webvh (`airport-electric`), which reads
  as a name but is only a path the DID's owner chose.

  The portal now asks the community's directory about each such author
  (`vtc/directory/query/0.1`, signed with the portal's delegated key, which
  `vtc/directory` already covers) and shows the name the directory shows this
  member. Where it shows none, the author is their shortened DID in monospace
  with a DID tag. The name an author gave themselves in the room still comes
  first, so the portal, the wallet's console and Keyring name them alike.

  Each author's name opens a card on hover, focus or tap: initials, name,
  nickname, pronouns, role and the full DID.

  Authors are looked up only in `open` and `attributed` rooms, whose host
  already sees who wrote what; asking about a private room's authors would tell
  the community who writes there. Only the DID is sent, never the room.

  The query task's generated types join `vta_sdk::openapi` and the console's
  wire types.



## [0.94.2](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.94.1...vta-sdk-v0.94.2) — 2026-11-25


### Fixed

- **credential-exchange**: Bind a Data Integrity VP's nonce and audience in the proof or the body ([#2814](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2814))

trustoverip/dtgwg-trust-tasks-tf#1358 settled where a Data Integrity
  presentation carries the verifier's nonce and audience
  (`credential-exchange/present/0.2`, `vtc/directory/card/present/0.1`): a
  consumer accepts the holder proof's `challenge`/`domain` (OID4VP §14.1.2) or
  the presentation's own signed `nonce`/`domain`; values stated in both places
  must agree; a presentation stating neither is refused. Producers should use
  the proof's members.

  Verifier (`vtc-service`): `verify_di_vp` checked only the body's
  `nonce`/`domain`. The new `check_di_binding` accepts either placement per
  value, refuses any proof `challenge`/`domain` (verified or not) or body member
  that names another value, and refuses a presentation that binds the nonce or
  audience nowhere. A proof's `challenge`/`domain` counts only from a proof that
  was verified: affinidi-data-integrity 0.9 hashes them as proof options, so
  they are signed (a test re-points a captured challenge and the proof fails).
  Card present now relies on it rather than its own pre-check, which stays for
  the elections tasks that still require the body members.

  Join present: a keyed `vp_token` whose key names no credential query of the
  criterion's DCQL query is refused (present/0.2). A bare SD-JWT-VC string is
  still accepted.

  Holders (`vta-sdk::vp::build_vp_token`, `vta-vault::present_di_vc`): the
  holder proof now also carries `challenge` = nonce and `domain` = audience. The
  body `nonce`/`domain` stay, so verifiers that read only those keep working.
  The keyed DCQL map the VTA produces is unchanged.



## [0.94.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.94.0...vta-sdk-v0.94.1) — 2026-11-24


### Added

- **vta-sdk**: Receive_health() counts DIDComm request/reply, not only TSP ([#2807](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2807))


## [0.94.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.93.0...vta-sdk-v0.94.0) — 2026-11-24


### Added

- Dtg-credentials 0.16 — a community may declare issuerScope directed ([#2802](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2802))

Moves to dtg-credentials 0.16, after DTG Core Credentials (Correlation
  Scope, VMC; trustoverip/dtgwg-cred-spec#86): a community's grant is
  `directed` at minimum, `public` where the community is open to outsiders.
  Only `pairwise` is refused. The library's `context-v3` (salting) feature is
  not enabled.

  Verifiers now accept a community credential declaring `directed` or
  `public`, and keep refusing anything narrower:

  - vta-sdk `vetting::eligibility` (a vetter's role VAC);
  - vtc-service `members::inbound_vmc` (the grant an acknowledgement binds to).



## [0.93.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.92.0...vta-sdk-v0.93.0) — 2026-11-24


### Build & CI

- **deps**: Affinidi-tdk 0.50 and affinidi-messaging-sdk 0.51 (trust-tasks-rs 0.41 across the SDK boundary) ([#2797](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2797))

* build(deps)!: affinidi-tdk 0.50 and affinidi-messaging-sdk 0.51 (trust-tasks-rs 0.41 across the SDK boundary)

  affinidi-messaging-sdk 0.51 and affinidi-tdk 0.50 move the messaging SDK onto
  trust-tasks-rs / trust-tasks-proof 0.41 (affinidi-tdk-rs #1189), the
  workspace's copy. Its generated Trust Task types are in the public API of
  vta-sdk and the crates that re-export it, so a consumer moves with it.

  - vta-sdk's TSP account/update document is built with
    `TrustTask::for_payload` again: the SDK's generated payload now implements
    the workspace's trust-tasks-rs `Payload` trait, so the named type URI the
    0.49 generation needed ([#2796](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2796)) is gone.
  - deny.toml: the mediator crates 0.55 (test-mediator, mediator-admin,
    mediator-tui) are now the only previous-generation crates in the graph.
    affinidi-tdk 0.49, affinidi-messaging-sdk 0.50, trust-tasks-rs and
    trust-tasks-proof 0.40 and jsonwebtoken 11 are listed only through them,
    and all drop together with mediator 0.56.



## [0.92.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.91.0...vta-sdk-v0.92.0) — 2026-11-24


### Build & CI

- **deps**: Move to the affinidi-tdk 0.49 generation, mediator 0.55 and trust-tasks 0.41 ([#2796](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2796))

* build(deps)!: move to the affinidi-tdk 0.49 generation, mediator 0.55 and trust-tasks 0.41

  The whole workspace moves together, as the generations do not mix:
  affinidi-tdk 0.49 with affinidi-crypto 0.4, affinidi-encoding 0.2,
  affinidi-data-integrity 0.9, affinidi-secrets-resolver 0.6,
  affinidi-did-common 0.5, affinidi-did-resolver-cache-sdk 0.9,
  affinidi-did-resolver-traits 0.2, affinidi-did-webs 0.14, affinidi-tdk-common
  0.8, affinidi-messaging-sdk 0.50, affinidi-messaging-didcomm 0.16,
  affinidi-messaging-delivery 0.3, affinidi-status-list 0.2, affinidi-bbs 0.5;
  the mediator crates 0.55 (test-mediator, mediator-admin, mediator-tui);
  trust-tasks-rs and its bindings 0.41 with jsonwebtoken 12; dtg-credentials
  0.15; agent-names 0.2; didwebvh-rs 0.8.3; jsonschema 0.61; heapless 0.9.4;
  plus the minor/patch bumps of the dependabot group (pgp, kube, rmcp,
  google-cloud-auth, …). The enclave proxy's resolver moves to 0.9 with it.



## [0.91.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.90.0...vta-sdk-v0.91.0) — 2026-11-18


### Added

- **vtc-service**: Serve vtc/storage/credentials/recipient/0.1 so the console seals for any DID method ([#2762](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2762))

* feat(vtc-service): serve vtc/storage/credentials/recipient/0.1 so the console seals for any DID method

  The console sealed a storage credential to the key it read from the
  community's same-origin /.well-known/did.jsonl. A did:webs community
  serves no log, so sealing always failed and the console fell back to
  `cnm`. A did:webvh community on a DID host failed the same way.

  The community now answers vtc/storage/credentials/recipient/0.1
  (trustoverip/dtgwg-trust-tasks-tf#1329):
  - It returns the Ed25519 key it opens sealed blocks with, as a did:key,
    plus the verification method that publishes it (item 2).
  - When its own DID resolves, the answer is checked against that
    document. If the document publishes a different signing key, the
    answer is `notPublished` (retryable) and carries no key, so nothing
    is sealed to a key that has rotated away (item 3).
  - It requires `vtc.rooms.admin`, the same authority as credentials/set
    (item 1).

  The console asks this task instead of reading did.jsonl. It accepts the
  answer only when it names the community's own DID (item 4) and seals to
  it as given (item 5).

- **vta**: Every DID the VTA holds through one method-neutral surface (vta/dids/*) ([#2763](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2763))

* feat(vta)!: every DID the VTA holds through one method-neutral surface (vta/dids/*)

- **vta-signing**: A small signing library the VTA and its callers share ([#2745](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2745))

* feat(keys): keys/sign-jws/0.1 — a VTA-built compact JWS walled off to JWT types

  Add a `keys/sign-jws/0.1` Trust Task that produces a compact JWS (a JWT) over
  a caller-supplied JOSE header and claims set, signed by a stored key. Unlike
  `keys/sign/0.1` it is not a general signing oracle: the VTA assembles the
  `b64url(header).b64url(payload)` signing input itself and signs it under
  `SigningDomain::ProtocolDefined`, so the result verifies as a JWS rather than
  as a VTA opaque-signing payload.

  The task is walled off so it can never be pointed at producing a credential or
  issuer artifact:

  - the finalized protected header's `typ` must be on a small allow-list of JWT
    profiles (`JWT`, `at+jwt`, `oauth-id-jag+jwt`, `dpop+jwt`, `logout+jwt`);
    anything else — e.g. a Verifiable Credential media type — is refused before
    the key is touched;
  - the VTA, not the caller, sets `alg` from the key, so a caller cannot request
    a signature under an algorithm the key does not implement or mislabel one;
  - the payload must be a JSON object (a JWT claims set); raw bytes still go
    through the opaque oracle, not here.

  Authorized exactly as `keys/sign` is — per the key's context — so the same
  context separation that walls off a signer's identities applies. Added to the
  dispatch table with the spec's (none / none / actsAsSubject) class, and
  acknowledged in `UNSPECCED_DISPATCHED_URIS` pending an upstream spec in
  trustoverip/dtgwg-trust-tasks-tf (dispatched unvalidated like any
  unknown-schema task until then).

  Enables the Agent Gateway to delegate JWT signing (STS access tokens, ID-JAG)
  to the VTA while keeping the JWT-signing path structurally separate from
  credential signing.



## [0.90.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.89.0...vta-sdk-v0.90.0) — 2026-11-15


### Build & CI

- **deps**: Affinidi-messaging-sdk 0.47, TDK 0.45, trust-tasks 0.39 and mediator 0.52, with delivery receipts and mediator wake ([#2741](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2741))

* build(deps)!: move to affinidi-messaging-sdk 0.47, affinidi-tdk 0.45 and trust-tasks 0.39

  affinidi-messaging-sdk 0.47.2 (-core 0.1.12, -delivery 0.2.0), affinidi-tdk
  0.45 with what it carries (affinidi-crypto 0.3, data-integrity 0.8.7,
  did-common 0.4.7, vc 0.3, sd-jwt 0.2, sd-jwt-vc 0.3, mdoc 0.6,
  oid4vc-core 0.1.11), trust-tasks-* 0.39 (the SDK's own copy, so one
  trust-tasks-rs across the boundary) and mediator 0.52 (test-mediator,
  -admin, -tui).

  affinidi-sd-jwt 0.2 builds the kb-jwt verifier from the credential's own
  cnf.jwk and requires aud, nonce and a fresh iat: the VTC's OpenID4VP
  verifier now checks the kb-jwt iat (600 s, RFC 9901 §7.3), which it did
  not before.

  SchemaValidator, so the private jsonschema 0.46 copy
  (jsonschema-trust-tasks) is gone. CompiledSchema is removed and
  SchemaError is trust_tasks_rs::validate::ValidationError.

  cargo deny: the fancy-regex skip goes; jsonschema and jsonwebtoken stay
  duplicated upstream (trust-tasks-rs 0.39 on jsonschema 0.49,
  trust-tasks-https 0.39 on jsonwebtoken 10).



## [0.89.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.88.1...vta-sdk-v0.89.0) — 2026-11-14


### Added

- **rooms**: Load older by version (records/list 0.8, keys/browse 0.6) and host limits in rooms/info 0.5 ([#2727](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2727))

* build(vti-specs-rooms): pin rooms/records/list 0.8, rooms/keys/browse 0.6, rooms/info 0.5

  trustoverip/dtgwg-trust-tasks-tf#1289, for #2294 points 3 and 4. Older versions
  stay pinned beside them while they are still served or sent. The registry's
  in-place refresh of rooms/records/put 0.1-0.5 and rooms/keys/list 0.2 (marking
  them superseded) is left out: adopting put/0.6 is separate work.



### Build & CI

- **deps**: Enforce cargo-deny bans/sources, drop unused deps, hoist shared deps, forbid unsafe ([#2708](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2708))

* build(deps): enforce cargo-deny bans/sources, drop unused deps, hoist shared deps, forbid unsafe

  pgp, openssl only via webauthn-rs 0.5, no wildcards, and
  multiple-versions = "deny" with a skip list of today's duplicates grouped by
  cause. The two advisory ignores cargo-deny reports as not detected
  (RUSTSEC-2026-0381, RUSTSEC-2024-0436) are removed, the stale [graph]
  comment rewritten, and the yanked crypto-bigint 0.7.6 moved to 0.7.11.

  ring leaves the VTA and VTC graphs; it stays only under attest-verify.

  removed from 19 crates; deliberate ones are listed under
  [package.metadata.cargo-machete] ignored. A tier-0 "manifest hygiene" CI job
  runs cargo-machete and the lint check.

  once in [workspace.dependencies]; vta-tee inherits aws-lc-rs. The five
  crypto crates carry real minimum-patch floors, enforced by
  check-workspace-version-reqs.py.

  (check-workspace-lints.py); unsafe_code = "forbid" workspace-wide, with
  the four crates that need unsafe restating the table at "deny" and
  rewritten safely. The two missing publish = false comments are added.



### Changed

- **vtc**: One typed routing table for every Trust Task family; routes/ is the HTTP surface only ([#2732](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2732))

* refactor(vtc): route every Trust Task family through one typed AsyncDispatcher

  #2728 split trust_tasks/mod.rs into handler files but left three routing
  styles: about sixty direct arms in `dispatch_typed`, thirty-three family
  modules each keeping a `URIS` list beside a `match` that re-matched it (one
  `FAMILIES` table arm), and typed `AsyncDispatcher` registration for rooms and
  git-ns. A hand-kept `DISPATCHED_URIS` (540 lines) had to agree with all of
  it, and already did not: `auth/step-up/requests/show/0.1` was routed but not
  listed, so discovery never advertised it.

  - `trust_tasks::routing`: one `AsyncDispatcher` every family registers on,
    keyed on the generated payload type (`on!(routes, P => handler)`). The URI a
    handler answers is `P::TYPE_URI`; the served set is the table itself
    (`routing::served_uris`), and `dispatched_uris()` (that plus discovery)
    replaces `DISPATCHED_URIS` for the unsupported-version hint, discovery, the
    size gate and the censuses.
  - Each family exposes `register(Routes) -> Routes`; every `URIS` constant,
    every family `dispatch` and the `FAMILIES` table are gone, and the direct
    arms moved into their handler files' `register`. Families whose verbs share
    an authority check before the payload is read (backup, website, the
    administrator's passkeys) route through a small `Op` enum, not a URI match.
  - Handlers are registered on `Received<P>`: routed and policed as `P`, but
    handed the JSON as received, so every handler still reads it against the
    schema before parsing it and still resolves the signer's authority before
    reading the payload (a typed downcast in the router would reverse that
    order and change which refusal a stranger gets).
  - Censuses: no URI is registered twice (the dispatcher would silently keep the
    later one), and none is also a rooms or git-ns task.
  - The URI constants nothing but the removed lists named are deleted; the ones
    only tests name stay behind `#[cfg(test)]`.

  Behaviour is unchanged except that discovery and the version hint now list
  `auth/step-up/requests/show/0.1`, which was always served.

- **vta**: Decouple vta-cli-common, split key/room modules, extract vta-test-support, share reject helpers and service plumbing ([#2730](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2730))

* refactor(vta): put vta-cli-common and dialoguer behind cli-synthesis ([#2566](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2566))

  Only the `vta` binary's offline CLI modules and setup wizard use them,
  and the binary already requires `cli-synthesis`. The library — and so
  vta-enclave — no longer compiles vtc-client, ratatui, qrcode, dialoguer
  or crossterm: `cargo tree -p vta-enclave -e normal` drops from 981 to
  ~935 unique lines.

  The vti-rooms comment claimed `default-features = false` kept the host
  half out of the build; feature unification through vti-rooms-dtg (which
  verifies through `vti_rooms::authz`) turns `host` back on. Say so,
  and why it costs nothing new.

- **vtc**: Vtc-audit leaf crate, one regorus engine, typed error codes, trust_tasks split, AdminActor ([#2728](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2728))

* refactor(vti-common)!: move the VTC's audit-event vocabulary to a new vtc-audit leaf crate



### Documentation

- Operator guides, CLI remediation strings and the crate map match the tree, checked in CI ([#2706](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2706))

* fix(cli): operator-facing remediation strings name commands that parse

  Every error, hint and --help string that tells an operator what to run now
  names a command the current pnm / vta / cnm accepts ([#2631](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2631)): the retired
  `pnm webvh …` / `vta webvh …` surface becomes `did-mgmt servers|dids …`,
  `pnm auth login` (pnm has none) becomes `pnm setup`, `pnm acl delete`
  takes the DID positionally, `list-domains` sits under `dids`, the backup
  descriptor hints no longer name `pnm backup save|restore`, and stale doc
  comments (`pnm passkey-enroll-token`, `vta export-mnemonic`, `cnm community
  info`) are corrected. A pnm and a vta test parse each remediation command
  through Cli::try_parse_from.

  The --template help is derived from vta_sdk::did_templates::BUILTIN_NAMES
  and no longer lists the retired did-hosting-* template names ([#2635](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2635)). The
  `rooms keys key-package` help gives the 14-day KeyPackage lifetime the code
  holds ([#2632](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2632)), and `rooms prune` no longer says a prune reaches the host
  only: members' VTAs discard rungs at or below the epoch floor ([#2633](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2633)).



### Fixed

- **cli**: CLI and MCP operator UX sweep (confirmations, secrets off argv, JSON everywhere, room defaults, tool-level MCP errors) ([#2726](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2726))

* fix(cli): a corrupt profile is fatal, saves are atomic, one start-up for pnm and cnm, --version and completions



### Performance

- **vta**: Cache compiled schemas and policies, verify once, bound sweeps and list pages ([#2713](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2713))

* perf(vta-sdk,vta-service): compile each Trust Task payload schema once ([#2622](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2622))

  trust-tasks-rs 0.37's against_schema / validate_value parse and compile the
  schema on every call. vta_sdk::schema_cache keeps the compiled validator by
  the &'static schema text's address (the same technique as trust-tasks-rs
  0.38's SchemaValidator), with the jsonschema release trust-tasks-rs 0.37 uses
  so the check and its error text are unchanged. The dispatch spine, the SDK's
  send-side check, room act, notifications, rooms, task consent, vetting and
  the VTA's per-handler payload checks use it.

  trust-tasks-rs 0.38 moves in lockstep with affinidi-tdk and the messaging
  SDK, so the bump is left to that train; this module then wraps
  SchemaValidator.



### Security

- Invite grants, CSRF/HSTS/cookies, x5c path checks, guarded status-list fetch, vault zeroize, consent payload types ([#2710](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2710))

* security(vtc): a wallet admin invitation's entry expires with it until claimed, and goes with a revoke ([#2660](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2660))

  vtc/admin/invites/create/0.2 item 3 writes a wallet invitation's administrator
  entry when the invitation is issued, and the code wrote it permanent: revoking
  the invitation (which create 0.2 says withdraws the authority it confers) or
  letting it lapse left an unexpiring community administrator nobody claimed.

  The entry is now written to expire with the invitation and recorded beside it
  (install::InviteGrant, keyed by jti). vtc/install/claim/finish/0.3 makes it
  permanent once the DID has proved itself with the token and claim code;
  vtc/admin/invites/revoke/0.1, and the void after five wrong claim codes,
  remove it (with its sessions and delegations) if it is still exactly what the
  invitation wrote. A lapsed or still-provisional entry no longer blocks a new
  invitation for the same DID. The offline `vtc admin invite --did` writes the
  same provisional entry.

  Deferring the write to the claim, as passkey invitations do, would contradict
  create 0.2 item 3 and claim/finish 0.3 item 7, so the entry is still written
  at mint.



## [0.88.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.88.0...vta-sdk-v0.88.1) — 2026-11-13


### Fixed

- **vta/vtc/voting-service**: Follow-ups to #2676, #2677 and #2678 ([#2684](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2684))

* fix(vta,vtc): keep no copy of further bearer-bearing responses for redelivery

  Follow-up to #2677.



## [0.88.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.87.0...vta-sdk-v0.88.0) — 2026-11-12


### Added

- **vtc**: A VTC can take a level-1 did:webs as its own DID ([#2698](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2698))

* feat(vta-sdk): vtc-host-classical, the VTC template a level-1 did:webs can carry

  A level-1 did:webs holds one key-state signing key, and CONVENTIONS.md 0.2
  §9.2 refuses vtc-host's second (post-quantum) signing slot as keyAlgorithm and
  forbids a VTA to drop what a template describes; the template keys block has no
  optional slot (vta/did-templates/* 3.1). So a did:webs VTC (VTI-KEY-001) names a
  template that does not ask for the key: vtc-host-classical, vtc-host less the
  pq-signing slot, its verification method and its assertionMethod reference.
  It is derived from vtc-host when loaded, not shipped as a second file, so the
  two cannot drift (pinned by a test rendering both). The §9.2 check is
  unchanged: vtc-host stays refused, every other refusal stands.

  The §9.2 service rule reads a `{DID}#…` id as the DID's own fragment: a
  service supplied whole as a variable (SERVICE_TSP, SERVICE_DIDCOMM) keeps the
  placeholder, because a whole-value substitution is not substituted again, and
  was refused under did:webs as "not a fragment".

- **vta**: Provision an integration as a did:webs ([#2695](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2695))

The template var DID_METHOD=webs routes provision-integration's mint to
  create_did_webs: level 1, class `service` (VTI-KEY-192), shaped by the
  template with every CONVENTIONS.md 0.2 §9.2 check and refusal, gated by
  `[dids] webs_service_dids`, and published at WEBVH_SERVER (required: a
  did:webs has no serverless mode) on WEBVH_DOMAIN under WEBVH_PATH. No wire
  member is added to provision/integration/0.3: the method is a template var,
  as DID_METHOD=scid already was. A build without `webs` refuses the selection
  by name.

  The bundle stays SealedPayloadV1::TemplateBootstrap. Its keys are the
  key-state key and the designated X25519 key agreement key under the ids the
  did:webs document gives them (<did>#<CESR key>), config.did_document is the
  document the stream derives, and the stream itself rides a new
  TemplateOutput::WebsKeriCesr in place of a did.jsonl. It is emitted only for
  a did:webs, so every webvh/did:key/did:peer bundle is byte-identical; an
  opener that predates the variant refuses such a bundle by name. TemplateOutput
  becomes #[non_exhaustive] (breaking for vta-sdk Rust callers matching it
  exhaustively).

  Integration side: ProvisionResult(V2)::webs_keri_cesr,
  ProvisionResultV2::integration_secrets_bundle and
  DidKeyMaterialV2::secrets_bundle (the bundle a host service stores, led by
  the key its document lists for authentication);
  DidSecretsBundle::trust_task_signing_key_for picks that key by role
  (VTI-KEY-150) rather than the first Ed25519. vti-witness and
  vti-voting-service setup take `did_method = "webs"`, store keys by the
  bundle's ids and write no did.jsonl.

  build_did_secrets_bundle (what room-host fetches) now holds exactly the keys
  a did:webs document lists, led by its authentication key: it used to include
  the KERI pre-rotated successor (<did>#pre-rotation-<sn>), handing a service
  the key that controls the identifier's next rotation. ExportDeps gains
  `webs_ks` (breaking for vta-service).

- **vta**: A did:webs template's resolvedMethods is ignored, not refused ([#2691](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2691))

trustoverip/dtgwg-trust-tasks-tf#1170 (closing #1164) made a template's
  resolvedMethods member ignored, as @context is, in vta/webs/_shared/0.2
  §9.2: a did:webs node declares did:webs by using it, and the derivation
  renders no declaration of further methods (VTI-KEY-008). The checker
  follows, so VTI's node templates (dtg-witness, did-host-*, room-host,
  ballot-box) are now usable with vta/webs/dids/create/0.2; vtc-host is
  still refused, for its post-quantum second signing key.

- **vta**: Serve vta/webs/dids/create/0.2 — DID classes, did:webs service DIDs, templates ([#2689](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2689))

Pin vta/webs/dids/create/0.2 beside 0.1 (0.1 is now marked superseded
  upstream and stays served) and serve it.

  - Every 0.2 create states a DID class (relationship | persona | service,
    VTI-KEY-190 – 193), which WebsDidRecord now keeps (`didClass`, serde
    default; a 0.1 create records none and none is inferred). Setup records
    this VTA's own did:webs identity as `service`.
  - A level-1 did:webs service DID is enabled separately from creation by
    the new `[dids] webs_service_dids` (default false,
    VTA_DIDS_WEBS_SERVICE_DIDS), the name the specification's example uses;
    off refuses `service` with serviceDidNotPermitted (CONVENTIONS 0.2 §1.1).
  - didClassConflict (§1.2): a persona/relationship DID made primary of a
    context whose primary is a service DID (this VTA's own DID, or a service
    did:webs it created) — details.requiredClass "service"; a service DID
    replacing a persona did:webs primary. The MAY rule is implemented too:
    a template whose kind names only a node (mediator, dtg-witness,
    push-gateway, trust-registry, vtc-host, room-host, ballot-box,
    did-host-*) under a class other than service.
  - DID templates (§9): template/templateContext/templateVars resolve
    context → global → built-in (the webvh resolver), variables are checked
    (templateVarsInvalid with missing/unknown), and the document is checked
    against §9.2 by a new pure checker in vta-sdk
    (`did_templates::webs::{check_key_shape, map_webs_document}`, returning
    the first failing reason and the JSON Pointers it refused, or the
    designations). The template is rendered and checked once with
    placeholder keys before any key is derived, then again with the real
    DID and keys after the inception: create_did_webs now computes the
    inception (and so the AID and DID) before writing the designations, and
    still publishes before recording anything (R2.1).
  - `resolvedMethods`, carried by VTI's node built-ins, is refused as
    documentMember as §9.2 is written (trustoverip/dtgwg-trust-tasks-tf#1164);
    the fix, should the specification honour it, is one line in
    DOCUMENT_MEMBERS, and a test pins today's behaviour. `ai-agent` and
    `room` are representable today.
  - SDK: TASK_VTA_WEBS_DIDS_CREATE_0_2, retry-safety Keyed,
    VtaClient::create_did_webs_classed, fixes for the new codes.
    pnm webs create gains --class (sends 0.2; without it, 0.1), --template,
    --template-context and --var.

  Specification choices (conservative readings):
  1. 0.2 with didClass service and setPrimary on the context holding this
     VTA's own DID: 0.2 declares no code for "a create cannot re-identify
     this node", and its serviceDidNotPermitted now means only the switch,
     so it is the framework's permissionDenied. 0.1 still answers
     serviceDidNotPermitted.
  2. A templateContext the caller may not act in is permissionDenied
     (CONVENTIONS §8), not a silent fall-through to the global scope.
  3. An unresolved placeholder is reported in templateVarsInvalid's
     details.missing (the details schema has only missing and unknown).
  4. #1164: the specification's own dtg-witness example is refused under
     §9.2 as written.
  5. Setup's own key-role identity is recorded as class service; the service
     switch gates level-1 service DIDs only (key roles are not this family).
  6. A context provisioned for a VTC, VTN or host service carries no marker,
     so §1.2 item 1's second case is not refused (gap documented in
     docs/02-vta/did-webs.md).

  The designated aliases of a did:webs also carry its did:web twin and
  did:keri form (affinidi-did-webs designates them, as for 0.1), beyond the
  specification's example responses.

  Also fixes two clippy findings on this stack (Option::replace in role-key
  rotation, an item after a test module in webs_store).

- **vta**: A VTA whose own DID is a key-role did:webs — setup, first-boot self-registration ([#2679](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2679))

* feat(vta)!: create a key-role did:webs, and keep this VTA's own DID from being deleted

  S6 slice 2 (docs/05-design-notes/did-webs-in-the-vta.md §4, decision 2):
  a node's durable identity is a key-role identity (VTI-KEY-070,
  VTI-KEY-173), so create can mint one.

  - CreateDidWebsParams::key_roles: two more Ed25519 keys, each on its own
    path, designated as the attestation and operational role keys, and the
    independently derived X25519 key as the messaging key, through the
    did:webs key-role extension; the key event log's own key is in no
    relationship (VTI-KEY-071, VTI-KEY-184). Each role key's record is
    named by the id its document gives it, so the VTA finds it by role.
  - WebsDidRecord and CreateDidWebsResult carry the attestation and
    operational key ids.
  - delete refuses this VTA's own DID (permissionDenied): a node's identity
    is retired by re-identifying it.

  Off by default: personas and relationship DIDs are minted as before. The
  wire does not expose it yet (vta/webs/dids/create/0.2's didClass, S7);
  setup will (slice 3).

  Breaking (vta-service): new fields on WebsDidRecord (serde-defaulted) and
  CreateDidWebsResult.

- **rooms**: A live watch while a conversation is open (rooms/watch 0.2, rooms/keys/watch 0.2) ([#2671](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2671))

* feat(rooms)!: a room may turn off its watch signals' randomised delay (rooms/signal-delay/set 0.1, info 0.4, create 0.3, owner/register 0.3)

  Implements trustoverip/dtgwg-trust-tasks-tf#1084. A room's signal delay (randomised, the default, or none) is stored on the host's room record (absent = randomised, no migration) and applied by RoomWatches::fire from the room, never the watch request. Both hosts serve rooms/signal-delay/set/0.1 (admin, idempotent, audited), rooms/create/0.3 and rooms/info/0.4 beside create 0.2 and info 0.3. The VTA serves rooms/owner/register/0.3, passing recordRetention and signalDelay through to create 0.3 and refusing hostRefused on a host that does not take it. pnm rooms signal-delay show|set, pnm rooms owner register --chat; the VTC console shows the setting.

- **vta**: A VTA authenticates with its authentication key, and can resolve itself as a did:webs ([#2675](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2675))

S6 slice 1 (docs/05-design-notes/did-webs-in-the-vta.md §4): the plumbing
  a did:webs VTA identity needs, with nothing changed for a did:webvh VTA,
  whose authentication and signing key are both #key-0.

  - SelfKeys gains the authentication key: a key-role identity's
    operational key (VTI-KEY-072), which is the key every request,
    response and DIDComm sender of this VTA proves with (proofPurpose
    authentication). The VTA's resident key at boot, the offline CLI
    bridge's signer, vta status's DIDComm profile and the operational-
    secret fallback now load it; attestation artefacts (credentials, the
    VtaAuthorization VC, room-owner registration) keep the signing
    (attestation) key. load_vta_issuer_secret_from_store takes the SelfKey
    to load.
  - A did:webs VTA preloads its own document into the resolver from the key
    event log it stores; readiness probes did:webs over the network and
    names its keri.cesr URL.
  - didcomm_light and url_from_did handle did:webs;
    vta_sdk::resolved_methods::is_durable_identity is webvh, scid or an
    optional durable method (did_scid::is_durable keeps meaning "has a
    webvh log").

  Breaking (vta-service): DIDCommBridge::signing_only and
  preload_self_did_document take the webs keyspace;
  load_vta_issuer_secret_from_store takes a SelfKey; SelfKeys has an
  authentication field.

- **vta-sdk**: ResolvedMethods declarations and the VTI-KEY-009 refusals ([#2672](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2672))

* feat(vta-sdk): resolvedMethods declarations and the VTI-KEY-009 refusals

  The VTI specification now admits did:webs as an optional, alpha method
  for a node's durable identity (dtgwg-vti-spec#121). A node acts as an
  identity of an optional method only toward a peer whose verified current
  DID document declares it resolves that method, in a top-level
  resolvedMethods member (VTI-KEY-008); otherwise it sends nothing and
  fails with methodNotDeclared. A party that cannot rely on material
  without resolving a method it does not resolve refuses it with
  unsupportedDidMethod (VTI-KEY-009).

  - vta_sdk::resolved_methods: the required methods, what this build
    resolves and declares, the lenient reader of a peer's declaration,
    require_declared (the sending-side rule) and declare (with the JSON-LD
    term VTI-KEY-008 fixes).
  - The VTA declares did:webs in every document it mints, and so do the
    built-in templates for the nodes this workspace runs (vtc-host,
    room-host, dtg-witness, ballot-box). Templates for software outside it
    declare nothing.
  - Receive side: a proof by a DID of a method this party does not resolve
    is refused as DiProofError::UnsupportedDidMethod before any resolver is
    asked, and answered proofInvalid with details.reason
    unsupportedDidMethod and the method (the VTA, the shared Trust Task
    spine, the VTC).
  - Typed errors end to end: AppError::{MethodNotDeclared,
    UnsupportedDidMethod}, VtaError::{MethodNotDeclared,
    UnsupportedDidMethod}, read back from a Trust Task rejection and a REST
    body. The spine's app_error_to_reject also gains the NoMatchingProtocol
    arm it lacked (it answered internalError).

  Not breaking: DiProofError, AppError and VtaError are non_exhaustive.
  The documents the VTA mints and the four templates gain resolvedMethods
  and a further @context entry, which a DID-document consumer ignores.

  The sending-side check at the outbound seams follows separately; no
  node's own identity can be did:webs yet.

- **rooms**: A room may turn off its watch signals' randomised delay (rooms/signal-delay/set 0.1, info 0.4, create 0.3, owner/register 0.3) ([#2667](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2667))

* feat(rooms)!: a room may turn off its watch signals' randomised delay (rooms/signal-delay/set 0.1, info 0.4, create 0.3, owner/register 0.3)

  Implements trustoverip/dtgwg-trust-tasks-tf#1084. A room's signal delay (randomised, the default, or none) is stored on the host's room record (absent = randomised, no migration) and applied by RoomWatches::fire from the room, never the watch request. Both hosts serve rooms/signal-delay/set/0.1 (admin, idempotent, audited), rooms/create/0.3 and rooms/info/0.4 beside create 0.2 and info 0.3. The VTA serves rooms/owner/register/0.3, passing recordRetention and signalDelay through to create 0.3 and refusing hostRefused on a host that does not take it. pnm rooms signal-delay show|set, pnm rooms owner register --chat; the VTC console shows the setting.

- **rooms**: Open a conversation at its newest records (rooms/records/list 0.7, rooms/keys/browse 0.5) ([#2668](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2668))

Implements trustoverip/dtgwg-trust-tasks-tf#1088.

  Pins rooms/records/list/0.7 and rooms/keys/browse/0.5 in vti-specs-rooms,
  beside the versions already pinned.

  Hosts (room-host and the VTC, through vti_rooms): rooms/records/list/0.7 is
  served beside 0.5 and 0.6. `order: newestFirst` returns rows in descending
  version, each cursor continuing downward; `sinceVersion` stays a lower bound,
  tombstones and `lastPrune` are as oldest first, and the commitment, count and
  head are over the whole room. A cursor is bound to its order (`v<N>` oldest
  first, `n<N>` newest first) and refused with the declared `invalidCursor`
  under the other (Order item 5). `vti_rooms::storage::list_records_page_in`
  takes a `RecordOrder`; `list_records_page` is unchanged (oldest first).
  Records are keyed by key, not version, so both orders sort the room in memory,
  which is no more than every page already pays for its uncached whole-room
  commitment; a version index belongs with a cached commitment.

- **vta**: A member's room read marker, kept by their VTA and shared across their devices (rooms/keys/read-marker 0.1, keys/list 0.3) ([#2665](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2665))

Implements trustoverip/dtgwg-trust-tasks-tf#1086.

  Pins rooms/keys/read-marker/set 0.1, rooms/keys/read-marker/moved 0.1 and
  rooms/keys/list 0.3 (beside 0.2) in vti-specs-rooms. Only the three new
  versions are added to the lock; the existing pins keep their digests.

- **vta**: Serve vta/webs/dids/*/0.1; pnm webs; VtaClient did:webs methods; docs ([#2564](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2564))

* feat(vta)!: did:webs operations refuse in the codes the tasks declare; setPrimary, additional services, admin gate

  The did:webs operations return `WebsError`: a declared refusal (`WebsRefusal`:
  methodDisabled, serverNotFound, hostDoesNotHostWebs, domainNotServed,
  pathRefused, serviceDidNotPermitted, notFound, versionConflict, noChange,
  serviceIdConflict, deactivated, publishRefused) or any other `AppError`, so the
  Trust Task slice answers with the code the task declares instead of reading it
  from a message. A host's refusal is sorted by the code the host sent.

  Create resolves the domain before incepting (`WebsHost::resolve_domain`, which
  refuses one the host does not serve), takes `setPrimary` (refused as
  serviceDidNotPermitted on the context holding this VTA's own DID, VTI-KEY-001)
  and further designated services. Update, rotate and delete require the admin
  role, as their webvh counterparts do. `WebsDeps::from_app_state`; a borrowed
  host is a `WebsHost`.

- **vta**: Create, get and list did:webs DIDs (operation layer; no wire yet) ([#2561](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2561))

Step 4 of docs/05-design-notes/did-webs-in-the-vta.md, without the Trust Task
  handlers: the vta/webs/dids/* family is being specified, and the handlers will
  call these operations.

  - `webs` keyspace (vta-keyspaces): in ALL and BACKED_UP (a restored VTA must
    be able to continue the key event log); purged with its context
    (context_delete_effect Purged, and the purge is real:
    webs_store::purge_context, read on `contextId` alone so it runs without the
    feature); Orphaned for a DID deletion until vta/webs/dids/delete exists.
    `Keyspaces::webs` is not feature-gated, since a gated field changes the
    struct for every crate that builds one once any crate enables it.
  - `webs_store`: one WebsDidRecord per DID (the published keri.cesr, the
    ControllerState, the signing, successor and key agreement key ids).
  - `operations::did_webs::create_did_webs`: KeyMint and context gates; refused
    unless `[dids] webs_enabled` (new, default false, VTA_DIDS_WEBS_ENABLED);
    Ed25519 signing, X25519 key agreement and one pre-rotated successor derived
    under the context's base as did:webvh's are; KERI v2 inception (kt 1, nt 1)
    through affinidi-did-webs create_controlled; designated #didcomm and #tsp
    through this VTA's mediator; published to the did-hosting server as
    `method: "webs"` at slot `{path}/{AID}`, then (R2.1) key records and the
    row. The DID is computed as the host builds it, and a host that answers
    with another DID leaves nothing recorded. `get_did_webs` / `list_did_webs`.
  - `WebvhHostClient::publish_webs` and a `WebsHost` seam the operation is
    tested through.
  - vta-service feature `webs` (default on, not in vta-enclave), with
    affinidi-did-webs 0.12 (`create`), affinidi-keri 0.7, keri-core 0.7,
    keri-crypto 0.7. `affinidi-keri` brings LMDB (heed) that the controller
    path does not use; making it optional upstream is a follow-up.
  - Census entries: one raw seed access in did_webs/mod.rs (fresh keys at
    allocated paths), and two `mnemonic` slot paths that are not BIP-39.



### Changed

- **vta,vtc**: A node finds its own keys by role in its own DID document ([#2670](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2670))

A node addressed its own keys by fragment: `{did}#key-0` (signing),
  `#key-1` (key agreement), `#sealed-transfer-0`. That numbering is what one
  minting path gives a did:webvh, not a property of DIDs: a did:webs names each
  key by itself, and a key-role identity by its role's key (VTI-KEY-150). The VTC
  already read its ids from its document for messaging, yet registered its
  secrets under `#key-0`/`#key-1`, so on any other method the two never met.

  - `vta_sdk::node_keys::NodeKeyIds::from_document`: signing, authentication,
    key agreement and sealed-transfer ids from a node's own document, by
    `keyRoles` (attestation / operational / messaging) where the document has
    them, else by relationship (and the `sealed-transfer-0` assertion method a
    VTA's own did:webvh publishes). `conventional` is the did:webvh fallback.
  - `vta_service::self_keys`: the VTA's keys, each a key record id and a
    verification method, from its own document read from its own store (webvh
    log, did:webs key event stream; never resolved). Used by `init_auth`,
    `find_vta_key_paths`, the status trust-ping, the credential issuer key, the
    provision-integration VC and sealed-transfer keys, the offline CLI signer,
    and the VTA-as-room-owner key. `did:key` keeps its own shape.
  - VTC: startup and the status trust-ping register the secrets under the ids
    `vtc_key_ids` reads from the document (now through `node_keys`), and room
    files take the key agreement id it lists (`VtaStorage::with_key_agreement_id`,
    `#key-1` unless set).

  Nothing a did:webvh peer sees changes: a VTA's own did:webvh document, as the
  creation path renders it, gives exactly `#key-0`, `#key-1` and
  `#sealed-transfer-0` (tested), and a node whose document it does not hold falls
  back to them. A did:webs key-role document is read by role (tested).



### Fixed

- **vta**: A did:webs node acts toward any peer; withdraw the resolvedMethods gate (VTI-KEY-003, VTI-KEY-008) ([#2697](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2697))

* fix(vta,vtc)!: a did:webs node acts toward any peer; withdraw the resolvedMethods gate (VTI-KEY-003, VTI-KEY-008)

  Each party chooses its own identity method and still works with every
  other: a did:webs client talks to a did:webvh service, and a did:webs
  node reaches any peer. dtgwg-vti-spec#123 makes did:webs a required
  method every node resolves, with the key-role designation extension
  (VTI-KEY-003); a node never requires a peer to use a particular durable
  method (VTI-KEY-001); VTI-KEY-008, the resolvedMethods declaration gate,
  is withdrawn with its methodNotDeclared refusal; VTI-KEY-009 keeps only
  the receiving side.

- **vti-witness**: Bound witness sessions and the work one submission can cause ([#2682](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2682))

* fix(vti-witness): bound witness sessions and the work one submission can cause

  An identity that admits any opener (`allowed_parties` unset, the default)
  refused new sessions once `max_open` were open, and a session stayed open for
  its whole TTL. Openers with fresh DIDs could therefore hold every slot and keep
  members out by reopening. A submission's presentation was verified credential
  by credential, each resolving its issuer's DID, with no limit on how many
  credentials it carried. A failed submission left the session open, so the same
  session could be submitted to any number of times.

  - Opening: besides the per-opener cap, at most `max_open_per_party` open
    sessions may name one party as the counterparty. At `max_open`, an identity
    with no allow-list closes its oldest open sessions to make room. One with an
    allow-list still refuses (`witness/session:refused`, same message).
  - Submitting: a presentation carries at most 8 credentials, refused before any
    is resolved. Only credentials that could count are resolved and verified: the
    submitter's relationship credential, or a membership credential from an
    accepted community naming the holder. Any other credential is ignored, not
    resolved. The independence check still covers every credential.
  - After 3 submissions whose presentation does not verify, the session is
    closed (`SessionRecord.failed_submits`, defaulted for stored rows).

  Behaviour changes: a full open identity closes its oldest session rather than
  refusing; a second session naming the same counterparty is refused at the
  default per-party cap; a presentation with more than 8 credentials is
  refused; an extra credential that could not count no longer fails the
  presentation; a session closes after 3 failed submissions.

- **vta-service**: Outbound Trust-Task REST sends dial only vetted peer endpoints, through the guarded client ([#2687](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2687))

* fix(vta-service)!: outbound Trust-Task REST sends dial only vetted peer endpoints, through the guarded client

  A REST send's URL comes from the recipient's DID document, which whoever
  controls that DID writes, and the recipient of a room task is named by the
  caller. `Outbound::send_rest` posted to it with the ordinary REST client
  (timeouts and same-origin redirects only), so the endpoint could name a
  loopback or private-network service, the reply was read with no size limit,
  and a reply that was not JSON was copied into the error the caller saw. The
  push transport (`vti_common::trust_task_push::RestPushTransport`) had the
  foreign-fetch client but no URL check, and that client's resolver never sees
  an IP-literal host.

  - vta-sdk: `http::guard_peer_endpoint(url, policy)`. `https://` is decided by
    `guard_foreign_url`. `http://` passes only for an exact loopback host, and
    only with the private-endpoint opt-in. Userinfo is refused unechoed.
  - vta-service: `send_rest` (now `send_rest_to`, taking the policy) checks the
    URL with `guard_peer_endpoint` under `EndpointPolicy::process_default()` and
    sends through `foreign_fetch_client_for` with the same policy (no proxy, no
    redirects, a resolver that refuses non-public answers). The 30 s total
    request budget is kept. The reply is read under a 4 MiB cap
    (`read_body_capped`). A reply that is not JSON is reported by status, size
    and parse position; its text goes to the debug log only.
  - vti-common: `RestPushTransport::new` takes a `RestEndpointGuard`, run on each
    URL before it is dialled; a refusal is `MessagingError::NoEndpoint`. The VTA
    and VTC pass `guard_peer_endpoint` and build the client for the same policy.

  Behaviour changes: loopback and private-network peers (room hosts, DID
  hosting, push recipients) are reached only with `VTA_ALLOW_PRIVATE_ENDPOINTS=1`
  (the data-rooms quickstart already sets it); a peer's redirect is no longer
  followed; a reply over 4 MiB is refused; a non-JSON reply's body is no longer
  in the error.

- **status-list**: Bound every size read from a fetched Bitstring Status List ([#2674](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2674))

* fix(status-list): bound every size read from a fetched Bitstring Status List

  A fetched BitstringStatusListCredential is someone else's document, and
  the VTC sized its decode from it: `credentialSubject.statusSize` was taken
  as the list length, unbounded, and handed to the decoder, which allocates
  in proportion. In W3C Bitstring Status List v1.0 `statusSize` is the bits
  per entry, on the BitstringStatusListEntry (§2.1), not a list length — so
  a list carrying the conformant `"statusSize": 1` was also read as a
  one-entry list and refused for any index past 0.

  vtc-service (`recognition::verify`, used by recognise, join presentation
  and invitation checks):
  - The bit is read by `read_status_bit`, which bounds everything before
    decoding: the index (at most 4,194,304 entries, checked before the fetch
    too), the `encodedList` length, and the decoded length, which is the
    larger of `index + 1` and the spec minimum of 131,072 entries. Nothing
    the list declares sizes a buffer.
  - A list shorter than 131,072 entries, or than the index, is refused
    (§3.2 steps 9 and 10).
  - `statusSize` on an entry, or on a list, must be 1: the reader supports
    only 1-bit entries, which §1.3 allows. Anything else is refused rather
    than read as one bit.
  - A multibase `u`-prefixed `encodedList` (§2.2) is now read.

  The same reads elsewhere:
  - vta-sdk `vetting::status`: `MAX_STATUS_LIST_BITS` is now 1 << 22 (was
    1 << 26), since the decoder allocates about a byte per entry read; an
    entry whose `statusSize` is not 1 reads as Unknown.
  - vta-vault `status`: the resolver-supplied list size and `encodedList`
    length are bounded before decoding, the index is checked against the
    size first, and an entry whose `statusSize` is not 1 is refused.
  - vti-vtn: `VtnClient::get_url` reads the body under a 2 MiB cap
    (`MAX_FETCHED_BODY`) instead of buffering it whole; `StatusChecker`
    refuses an index past the end of the list (it read as clear) and an
    entry whose `statusSize` is not 1. `Bitstring::len_bits` is new.

  Behaviour changes: entries declaring `statusSize` other than 1 are
  refused (status Unknown / error) everywhere; in vtc-service a list
  carrying `statusSize: 1` is now read in full, one carrying any other
  value is refused, and a list longer than 131,072 entries is read past
  that point (it used to be read only to the first 131,072); indexes past
  4,194,304 are refused in vtc-service and vta-sdk; vti-vtn's checker
  errors on an out-of-range index instead of reporting Valid.

- **vta-sdk**: Did:webs is resolved over the network, though not a durable node identity ([#2560](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2560))

`is_network_resolved` named did:web, did:webvh and did:scid:vh:1, so a
  did:webs, whose key event log is fetched from its host, was treated as
  resolvable offline: the host session never probed it. It is now network
  resolved. `is_durable` is unchanged: VTI-KEY-001 does not name did:webs for a
  node's durable identity.

  Step 2 of docs/05-design-notes/did-webs-in-the-vta.md.



## [0.87.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.86.0...vta-sdk-v0.87.0) — 2026-11-10


### Added

- **rooms**: The VTA writes a grant's purposes into the credential it issues (issue-authority 0.3, VTI-ACL-110) ([#2546](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2546))

The VTA serves rooms/owner/issue-authority/0.3 beside 0.2. The request's
  `purposes` are stated in the VAC's subject unchanged (DTG context v2), and a
  request stating none issues a credential stating none, which grants `any`
  (*Purpose of use* item 1).

  A credential is a grant the caller writes, so it may not grant purposes the
  caller's own entry does not (VTI-ACL-107): a purpose the caller does not hold,
  or none at all from a caller whose entry lists purposes, is refused rather
  than issued narrower or wider (item 2). This applies to 0.2 as well, which
  cannot state purposes: a caller whose entry lists purposes asks 0.3.

  - vta-sdk: TASK_ROOMS_OWNER_ISSUE_AUTHORITY_0_3 (Keyed) and
    VtaClient::room_owner_issue_authority_for.
  - vti-specs-rooms pins issue-authority 0.3; get/0.4's bundle takes the
    upstream description change (trust-tasks-tf #1077).

- **rooms**: The key holder holds every opening to the caller's purposes (VTI-ACL-102) ([#2541](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2541))

* feat(rooms): the key holder holds every opening to the caller's purposes (VTI-ACL-102)

  Implements trustoverip/dtgwg-trust-tasks-tf#1076 at the VTA, as #2539 did for
  agent memory.

  Opening a room record discloses it, so it is purpose-bound (VTI-ACL-102). New
  versions rooms/keys/open/0.3, read/0.3 and file-key/0.3 carry the purpose the
  caller will use what it opens for (`purposeOfUse` on file-key, where `purpose`
  already means seal or open). The purpose is judged against the caller's stored
  ACL entry before anything is decrypted or the host is asked; one not granted is
  `purposeNotGranted`, disclosing nothing (VTI-ACL-103, -104). The earlier
  versions, still served, name none: served under `any` or a single listed
  purpose, refused as `taskFailed` under an entry listing more. Only a key to
  open a file is held to a purpose; a sealing key discloses nothing. Every
  opening's audit row records its purpose, served or refused (VTI-ACL-106).

  read/0.3 passes a named purpose to the host as rooms/records/get/0.4's, and
  asks get/0.3 of a host that answers unsupportedType.

  Not yet: room authority credentials stating purposes (VTI-ACL-110). A VAC has
  no such member until trustoverip/dtgwg-cred-spec#84 defines one, and
  dtg-credentials 0.13 refuses a VAC that carries it, so a chain grants `any`
  and the caller's entry is what narrows. issue-authority/0.3 is not pinned, and
  no host serves get/0.4 yet.

  The purpose helpers move from the memory handlers to trust_tasks::helpers.
  The signing test state now seeds the super admin's ACL entry, as a running VTA
  always has one.

- **acl**: Purpose of use on ACL entries and memory reads (VTI-ACL-100 – 110) ([#2539](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2539))


### Fixed

- **vta-sdk**: PurposeScope refuses `any` carrying purposes, and a duplicate purpose ([#2544](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2544))

An internally tagged enum let the unit variant ignore extra members, so
  {"scope":"any","purposes":[...]} parsed as any, and the listed variant's set
  folded a duplicate purpose silently (VTI-ACL-100). Payloads of the acl tasks
  are held to the schema before they are parsed, but a stored entry and an SDK
  response are not; parse through a strict wire form instead. Found writing the
  same type for dtg-credentials (OpenVTC/dtg-credentials#44).



## [0.86.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.85.0...vta-sdk-v0.86.0) — 2026-11-09


### Added

- **pnm**: Memory commands use vta/memory 0.2; the 0.1 client methods are deprecated ([#2521](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2521))

The registry marked vta/memory/{put,list,delete}/0.1 superseded when 0.2
  was published ([#2115](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2115)) and will withdraw them. `pnm memory` moves to 0.2:

  - `plant` is an unconditional 0.2 put and prints the version it took.
  - `recall <key>` uses `vta/memory/get/0.1`. A bare `recall` pages through
    `vta/memory/list/0.2` instead of loading the whole context in one
    response. The `--json` output keeps 0.1's `{ items: [{ key, value }] }`
    shape, so scripts keep working.
  - `delete` / `forget` is a 0.2 delete. 0.2 answers a key holding nothing
    with `existed: false`, but pnm still fails on it, as it did on 0.1's
    `notFound`, so a mistyped key is never reported as forgotten.
  - `wipe` deletes each item conditional on the version it listed, so an
    item another writer changed after the operator confirmed stops the wipe
    with a `versionConflict` instead of being deleted with the rest.

- **vta-service**: Versioned agent memory — vta/memory/{put,delete,list}/0.2 and get/0.1 ([#2115](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2115)) ([#2520](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2520))

Serves the memory versions specified in trustoverip/dtgwg-trust-tasks-tf#1067.
  0.1 keeps working against the same store.

  The store. Memory 0.2 has application state's semantics with one
  namespace: a per-context counter that is both the `expectedVersion` token
  and the `sinceVersion` watermark, conflicts that carry the winner's view,
  tombstones reaped behind a watermark, and a version index that makes the
  change feed paginatable. `operations::memory` therefore stores items as
  application-state records, under a fixed namespace in the MEMORY
  keyspace, instead of keeping a second copy of that machinery. The
  keyspace stays memory's own, so backup, purge-on-context-delete and the
  memory capabilities are unchanged.
  - `app_state::put_measured` with `ValueMeasure`: memory measures the
    UTF-8 text of a value (as `put/0.2` says), not its JSON encoding, so a
    note full of quotes or newlines does not hit the 64 KiB cap early.
  - 0.1 rows (`mem:<ctx>:<key>`) move into the versioned layout at boot
    (`memory::migrate_legacy`). The migration is idempotent and never
    drops data: an over-cap value (0.1 had no cap) moves uncapped, and a row
    it cannot place stays where it is. Context-delete purges both layouts.
  - Memory tombstones are reaped on app-state's retention window.
  - A memory call naming a context id that is not a valid context path is
    refused, keeping the layout's prefixes unambiguous.

  The tasks.
  - put/0.2: `expectedVersion`; `versionConflict` carries `currentVersion`
    and `currentValue`, but the value is withheld from a caller holding
    `memoryWrite` without `memoryRead` (a conflict is a read).
  - delete/0.2: tombstone; optional positive `expectedVersion`; deleting
    nothing succeeds with `existed: false`.
  - list/0.2: a snapshot (prefix, cursor/limit, values by default) or the
    change feed with tombstones; `highWatermark`, `watermarkTooOld`,
    `cursorInvalid`, `filterConflict`.
  - get/0.1: up to 256 named items, answered in `items` / `missing` /
    `deferred`.
  - An access refusal is the declared `contextForbidden` on 0.2 and `get`.
    0.1 still answers `permissionDenied`.
  - 0.1 on the new store: put is an unconditional put, delete leaves a
    tombstone and still answers `notFound` when nothing was live, and list
    drains every page.

- **contexts**: Context-create capability so an agent gateway can provision sub-contexts ([#2302](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2302))

* feat(keys): keys/sign-jws/0.1 — a VTA-built compact JWS walled off to JWT types

  Add a `keys/sign-jws/0.1` Trust Task that produces a compact JWS (a JWT) over
  a caller-supplied JOSE header and claims set, signed by a stored key. Unlike
  `keys/sign/0.1` it is not a general signing oracle: the VTA assembles the
  `b64url(header).b64url(payload)` signing input itself and signs it under
  `SigningDomain::ProtocolDefined`, so the result verifies as a JWS rather than
  as a VTA opaque-signing payload.

  The task is walled off so it can never be pointed at producing a credential or
  issuer artifact:

  - the finalized protected header's `typ` must be on a small allow-list of JWT
    profiles (`JWT`, `at+jwt`, `oauth-id-jag+jwt`, `dpop+jwt`, `logout+jwt`);
    anything else — e.g. a Verifiable Credential media type — is refused before
    the key is touched;
  - the VTA, not the caller, sets `alg` from the key, so a caller cannot request
    a signature under an algorithm the key does not implement or mislabel one;
  - the payload must be a JSON object (a JWT claims set); raw bytes still go
    through the opaque oracle, not here.

  Authorized exactly as `keys/sign` is — per the key's context — so the same
  context separation that walls off a signer's identities applies. Added to the
  dispatch table with the spec's (none / none / actsAsSubject) class, and
  acknowledged in `UNSPECCED_DISPATCHED_URIS` pending an upstream spec in
  trustoverip/dtgwg-trust-tasks-tf (dispatched unvalidated like any
  unknown-schema task until then).

  Enables the Agent Gateway to delegate JWT signing (STS access tokens, ID-JAG)
  to the VTA while keeping the JWT-signing path structurally separate from
  credential signing.

- **resolver**: Resolve did:webs (VTI-LNK-052, VTI-KEY-003) ([#2505](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2505))

Turns on the cache SDK's did-webs feature and raises its floor to
  0.8.47. From 0.8.46, did:webs resolution obeys the host policy did:web,
  did:webvh and did:scid already do; 0.8.47 is on did-webs 0.9 and keri
  0.5, which no longer turn on serde_json's preserve_order for the whole
  build (that broke idempotency hashes, page cursors and the VTI-08 stack
  budget here; #2500 hardened the hashes regardless).

  A contact's or peer's did:webs verifies when its KERI key event log
  verifies (VTI-LNK-052). A node's own identity stays did:webvh or
  did:scid:vh (VTI-KEY-001), and key-role identities are still never
  created under did:webs (VTI-KEY-173); resolving another method is
  VTI-KEY-003's MAY.

  A test holds the guard through the construction path every VTA and CLI
  resolver uses: a loopback, .local or metadata-address did:webs is
  refused by the host policy, not as an unsupported method, and its host
  is never contacted.

- **vtc**: Badge claim codes for events and the automatic badge counts (VTI-BDG-015, 025 – 027) ([#2494](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2494))

Phase 4 of member badges, from the chapter (dtgwg-vti-spec #108) and the wire
  (trust-tasks-tf #1059), pinned here.

  Claim codes (`vtc/badges/claims/{create,list,withdraw,redeem}/0.1`,
  `badges::claims`):
  - An owner (or `vtc.badges.admin`) issues a code for a community badge with a
    label, a time (at most 90 days ahead) and a claim limit. The code is 256 bits
    from the CSPRNG, answered once; the community keeps only its SHA-256 digest
    (`bcdig:`), the record (`bclaim:`, indexed by badge) and a marker per member
    who redeemed it.
  - A member redeeming it is admitted as on an approved request (VTI-BDG-024):
    the claim is reserved - counted and marked under the badges lock - before the
    credential is issued, and released if the key holder fails, so a limit is
    never exceeded; then `credential::issue_with_new_award` issues the badge
    credential with a new accepted award (giver = the code's issuer) as evidence,
    offers it, and records the membership. Unknown, expired, exhausted,
    withdrawn and retired-badge codes answer `codeInvalid` alike;
    `alreadyClaimed` and `alreadyHeld` refuse a second claim.
  - Withdrawing stops a code; claims made stand. Retiring a badge withdraws its
    codes. `claims/list` never answers a code.

  Rule counts (VTI-BDG-015): an automatic badge's rule may read
  `kudosReceived`, `ideasSelected` and `electionTickets` with `atLeast` and
  `count`. `groups::check_badge_rule` admits them; `check_rule` (any other group)
  refuses them. `badges::rule_counts` counts from the community's own records at
  each recompute - accepted kudos awards, selected ideas by proposer entry,
  tickets by the member's current DID (never whether a ballot was cast).
  Accepting kudos, selecting an idea and issuing a ticket kick the dynamic
  sweeper (VTI-DIR-072).

- **vtc**: A holder shows a badge award outside the community — share, unshare, the verification location and the baked picture (VTI-BDG-070, 071) ([#2489](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2489))

* feat(vtc): a holder shows a badge award outside the community — share, unshare, the verification location and the baked picture (VTI-BDG-070, 071)

  Serves `vtc/badges/awards/share/0.1` and `unshare/0.1` (pinned in #2487) and
  answers the holder's own awards on `vtc/badges/show/0.1` (`myAwards`,
  trust-tasks-tf #1057, refreshed here).

  Sharing is the holder's own choice, award by award, for a badge marked
  `shareableOutside`:

  - `badges::share`: a 256-bit token generated for the share and derived from
    nothing (`bshare:<token>` -> award, `Award.shared` with the locations and
    `since`); a repeat share answers the same locations; `unshare` discards the
    token, revokes nothing, and a later share answers new ones.
  - What is served is the holder's credential exactly as issued: each time
    `credential::issue` signs one in the outside regime it is kept at
    `bcred:<badge>:<entry>`, so a repeat award or a renewal is served at the same
    location (share item 10). A holder whose credential predates that is issued
    it again on their first share (outside the lock, as every issue is).
  - `GET /badges/shared/<token>`: the credential (`application/vc+ld+json`) to a
    verifier; to a browser, a page saying what the community verifies of it
    (issued by it, in its validity period, its slot in the community's
    revocation list clear), with its own CSP. `GET .../image.png`: the badge's
    picture as a PNG with the credential baked into an `iTXt` chunk
    (`openbadgecredential`, Open Badges 3.0 baking). Unauthenticated,
    parent-root, let through the host-surface gate; neither names another
    holder or a count (VTI-BDG-071).
  - A share ends with `unshare`, a take-back (`awards/revoke`), retiring the badge
    and the holder's departure (`badges::on_departure`); `share::resolve`
    re-checks the award, the token and the badge on every request, so a stopped
    share answers the same `404` as a token never issued.
  - Refusals as declared: `badgesOff`, `notFound` (unknown, another's and not
    accepted alike), `notShareable` (`insideOnly` | `kudos` | `retired`),
    `publicLocationUnavailable` (no `public_url`).
  - `settle_after_revoke`'s re-issue is factored out as `reissue`, which now
    re-reads each award under the badges lock before recording the credential on
    it, so it never writes back a stale award (and its share) over a newer one.

- **vtc**: Member badges in the console and the member portal (VTI-BDG-001 – 095) ([#2479](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2479))

The pages over the vtc/badges/* 0.1 family #2477 serves.

  Console (Community → Badges, `plugins/badges.tsx` over `lib/badges.ts`):
  every badge the administrator or owner may see; the settings — on or off,
  who may make a kudos badge (nobody, chosen roles and groups, every member),
  the limits — behind vtc.config.admin and a bound step-up; defining a
  community badge (vtc.badges.admin) with its picture, credential regime,
  rules, who sees its holders, an automatic rule where the settings allow it,
  and its owners; and one badge's page: edit, give to chosen members or to a
  group, decide requests for it and appoint its owners (the badge group's
  requests and managers, through the groups' tasks), every award given and
  taken back with a reason, a kudos badge's givings and its promotion, and
  retiring it (step-up for a community badge). Every act is signed by the
  console key (VTI-BDG-095).

  Portal (`#/badges`, `members/Badges.tsx` over `members/badges-api.ts`):
  offers accepted or declined one by one (a decision surface drawn out of the
  community theme's reach); the wall — order, pins within the limit, hide and
  show again, who sees it; every badge to browse; one badge with its holders,
  asking its owners for it (vtc/groups/join on the badge group), giving a
  kudos badge; making a kudos badge with a picture uploaded from the browser.
  A member's directory card shows their wall, pinned first, with the kudos
  total where the community shows it, and lets another member give them a
  kudos badge from there. The home page gets a Badges tile and an attention
  line for offers waiting. Every act is signed by the portal's delegated key.



### Fixed

- **vta-sdk**: Reconnect a TspSession whose websocket the mediator closed ([#2503](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2503))

The mediator closes every websocket when the access token it was opened
  with expires (close 1008, "authentication token expired"; 900 s by
  default). `TspSession::request` reconnected only after a reply timeout, so
  a long-lived session kept the dead socket and every later request failed
  at once with "TSP websocket closed by the mediator". vtc-mcp, which holds
  one session for the life of the MCP server, stopped working after a
  quarter of an hour.

  A request that finds the socket closed or broken now reconnects once (a
  fresh authentication, so a fresh token) and keeps waiting on the same
  waiter until its own deadline, or STRANDED_REPLY_GRACE if that is later.
  The request went out over the TSP transport's HTTP post, so its reply is
  in the inbox and the new socket's flush-on-connect delivers it; nothing
  is resent.

  Concurrent requests failing on the same close share one reconnect: the
  session numbers its sockets, and a waiter reconnects only if the socket
  it saw die is still the current one. Each opening its own would evict the
  one before, losing any reply already flushed onto an evicted socket
  (raw-TSP mode deletes a frame once written).

  tests/e2e/tests/tsp_reconnect_on_close.rs drives both cases against a
  TestMediator with a 5 s access token; both fail on the previous code with
  the production error.



## [0.85.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.84.0...vta-sdk-v0.85.0) — 2026-11-05


### Added

- **collection**: Collection by default is a stored setting of each trust context, with an off-only operator suspension (VTI-NTF-094 – 098) ([#2467](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2467))


## [0.84.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.83.0...vta-sdk-v0.84.0) — 2026-11-05


### Added

- **vtc-service**: Preview a network before joining it — vtc/networks/preview/0.1, the console's join form and cnm networks preview ([#2464](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2464))
- **elections**: Check a vote after close against the head the community kept (VTI-VOT-053) ([#2460](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2460))

The VTA kept each receipt and could check it against a head and an
  inclusion proof, but nothing ever handed it either after close. Now:

  - VTA: vta/pcs/voter/receipts/list/0.1 returns the receipts kept for an
    election, whole, and the ballot box recorded at registration.
    vta/pcs/voter/read/0.7 also signs vtc/elections/tombstones/show/0.1, so a
    member can read the heads a community keeps once the election's board is
    deleted (VTI-BRD-009). voter/receipt answers notIncluded for a head too
    small to hold the cast before it looks at a path (consumer item 7.2), as
    the ballot box gives no inclusion proof for one.
  - vta-sdk: pcs_voter_receipts_list(_json); pcs_voter_read_json sends 0.7 only
    for a tombstone read, so list and show keep working against an older VTA.
  - pnm elections verify <id>: reads the head the community kept at close
    (show, or the tombstone on electionUnknown), lists the receipts, fetches
    each cast's voting/board/inclusion from the ballot box over its own
    connection, unsigned, and has the VTA check it. A cast the head omits is
    printed in red and the command fails.
  - Member portal: "Check my vote in my wallet" on a closed or tallied
    election, for a wallet that offers checkVote. The wallet answers in its
    own window; the page is told nothing.
  - Docs: pcs-engine.md step 7, elections.md.

  Pins vta/pcs/voter/read 0.7 and vta/pcs/voter/receipts/list 0.1 from the
  Trust Task PR's registry build (read 0.2/0.3/0.6 take its new deprecation
  notes); lock reset to trusttasks.org.

- **boards**: Appoint a board's facilitators (VTI-BRD-090 – 093) ([#2459](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2459))

Serves vtc/boards/facilitators/{add,remove,list}/0.1. Any facilitator of a board
  appoints an active member to facilitate it: a resource grant of vtc.boards.manage
  at board:<boardId> on the member's own entry, beside their role, delegated by and
  bounded to the signer's own holding, so a member with no administrative role can
  run one board and nothing else. A facilitator steps down; only a holder of
  vtc.boards.manage unqualified ends someone else's appointment. When the appointer
  departs or stops facilitating the board, the appointment goes to an
  acl.grants.review item (boardGrants) and is withdrawn on decline or at the
  deadline; deleting the board withdraws every appointment to it. Every change is
  audited as BoardChanged by entry, never DID.

  The grant/review/withdraw machinery of group managers moves to
  acl::appointment and now serves both kinds; ResourceGrant::confers answers
  vtc.boards.manage for the exact board only.

- **rooms**: The VTA watches rooms for its clients (rooms/keys/watch, rooms/keys/changed), act/0.12, and memberProfile's tie-break and rewrite near the head ([#2461](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2461))

* feat(rooms)!: the VTA watches rooms for its clients (rooms/keys/watch, rooms/keys/changed), act/0.12, and memberProfile's tie-break and rewrite near the head

  rooms/keys/watch/0.1, rooms/keys/changed/0.1 and rooms/keys/act/0.12
  (trust-tasks-tf #1040), pinned in vti-specs-rooms (act 0.8-0.11 are now
  marked superseded upstream, so their uses carry allow(deprecated)).

  The VTA serves rooms/keys/watch/0.1: up to 64 rooms at one host, one
  outcome per room. A delegate is refused permissionDenied, a member the
  VTA holds no authentication key for that the caller may act as is
  refused memberNotPrincipal (details.member), a room named twice is
  malformedRequest. Each room is its own rooms/watch/0.1 at the host,
  completed as act/0.12 completes one (presentation narrowed to read,
  granted to and signed by the member), with an address of the VTA's
  own: a did:peer:2 minted for that one watch from fresh keys, whose
  only service is DIDCommMessaging at the VTA's mediator. A re-arm of an
  unfired watch keeps its address; every other arming takes a new one.
  Per room: notAMember, actionNotHeld, limitReached (the VTA's own bound:
  64 per member, 64 per caller, 256 in all; a VTA with no mediator holds
  none), hostUnreachable, or hostRefused with the host's code unaltered.

  The record (operations::room_key_watch, keyspace room_key_watches,
  encrypted at rest, excluded from backup) is Recipient item 6's list and
  nothing else: caller, member, room, host, address and its keys, lapse.
  messaging::watch_addresses holds one mediator connection per address
  and runs the sweep. A rooms/changed at an address is passed on only
  when DIDComm authcrypt proved the watch's host as sender, it names the
  watch's room, and the watch has not lapsed; the watch is forgotten
  before the pass-on is sent. rooms/keys/changed carries roomId, member,
  host and latestVersion only, signed by the VTA, through the push path
  task-consent/granted uses, without a doorbell (Producer item 5) and
  with a deadline of one attempt window, so an accepted push is never
  re-sent (Producer item 4). A watch is also forgotten when cancelled,
  at its lapse (never later than the host's expiresAt, 30 days at most),
  when its caller loses standing to act as the member, and when the
  member's credentials for the room are gone. rooms/changed addressed to
  the VTA's own DID matches no watch and is dropped.

  rooms/keys/act/0.12 is served beside 0.8-0.11; its table adds
  rooms/watch/0.1 (read). A watch whose address is the caller's DID, the
  VTA's or the member's is refused malformedRequest (Producer item 6;
  Recipient item 6).



## [0.83.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.82.0...vta-sdk-v0.83.0) — 2026-11-05


### Added

- **vtc-service**: Join a network from the console's Networks page or cnm networks ([#2458](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2458))

The community side of Verifiable Trust Network membership (vtc/networks/*/0.2) had no
  caller: no console page and no cnm command sent join, leave or repudiate.

  - Console: Community → Networks (/admin/networks, vtc.config.admin) lists the
    memberships with their credentials (the network's listing and grant, the community's
    acknowledgement or repudiation, the registered groups), and joins, leaves or rejects a
    listing through the console's operation-bound step-up. A network's invitation links to
    /admin/networks?join=<network url>&network=<network DID>. A roleUnassigned refusal adds
    a row for the role; only groups with a DID of their own are offered.
  - cnm networks list | show | join <url> --network <did> [--group role=groupId]... |
    leave | repudiate, through cnm's step-up hand-off.
  - join, repudiate and leave now run every check that would refuse them before asking for
    the step-up (join_preflight, repudiate_preflight, leave_preflight), so a join that
    cannot succeed costs the administrator no passkey gesture (VTI-APV-015).
  - vta-sdk exposes the vtc/networks/{list,show,join,leave,repudiate}/0.2 schemas to the
    OpenAPI document, so the console's wire types are generated, not written by hand.

- **rooms**: Members' names in a room (memberProfile), and rooms/watch with its rooms/changed signal on both hosts ([#2457](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2457))

A member's name in a room (trust-tasks-tf #1035, rooms/_shared/0.3
  member-profile): a record of kind `memberProfile` whose `title` is the
  name. `vti_rooms::member_profile` holds the writer's and reader's rules
  (MemberName: one line, no controls, at most 64 code points after NFC;
  empty or white space withdraws; MemberProfileRecord /
  MemberProfileCleartext shapes; `Names`, which takes per author the most
  recently stored version and refuses a rewrite by anyone but the original
  author). `record_members::used` names `memberProfile` for a body of that
  kind, so the writer's rule asks for `kind` and `memberProfile` listed;
  the SDK's copy (`RECORD_KIND_VALUES`, `MEMBER_PROFILE_KIND`) is pinned
  equal by the existing test. No host, seal or act change: a key holder
  seals the body unchanged, as the schema says. `pnm rooms name set|clear`
  writes the record (seal/0.3 + act/0.11 on sealed tiers, put/0.5 on open),
  over the member's existing name record when it holds one; `pnm rooms
  list|get|read` show a name record as a name, never a note, and an
  author's name beside their DID.

  rooms/watch/0.1 and rooms/changed/0.1 (trust-tasks-tf #1036), pinned in
  vti-specs-rooms. `vti_rooms::watch` is the host-neutral half both hosts
  call: authorized as a listing (`read`), with the task's chainTooDeep and
  subjectBindingMissing; one watch per room and address in its own
  keyspace (host state, never backed up, never consulted to authorize);
  lease 7 days by default, 30 at most, never past the presentation's
  first credential lapsing (`VerifiedChain::valid_until`, new);
  addressUnreachable when the address offers no transport the host
  speaks; limitReached past 1024 per room or 16 per member. After any
  successful room task the room's watches past their watermark are
  removed under one lock and signalled once, after a 2-6 s randomised
  delay, with the room and its latest version only; a watch whose
  presentation the held revocation list withdraws never fires. room-host
  signals over its mediator session (TSP before DIDComm, by service type);
  the VTC over `PeerTasks::send_one_way`, signed as the community. Neither
  sends REST or retries.



## [0.82.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.81.0...vta-sdk-v0.82.0) — 2026-11-04


### Added

- **rooms**: The VTA serves rooms/keys/browse/0.4 and the rooms/keys/read/0.2 batch; the SDK and pnm write kinds, replies and reactions under the room's recordMembers ([#2452](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2452))

The last stage of trust-tasks-tf #1027.

  The VTA serves rooms/keys/browse/0.4 (list/0.6 rows passed through as served, list/0.5 on
  unsupportedType) and rooms/keys/read/0.2: one record or up to 32, get/0.3 with the host's
  createdAt, createdBy and bodyStoredAt (get/0.2 on unsupportedType), each key answered on
  its own with the code and details it would have been refused with alone, notAttempted past
  512 KiB of answers or 15 s, whole-request refusals as one trust-task-error, and repairs once
  per batch under the per-member lock. read/0.1 is answered by the same reader.

  vta-sdk gains room_browse, room_read, room_read_batch, room_seal_as_principal_v0_3,
  room_act_v0_11 and the writer gate room_check_record_members (typed
  VtaError::RecordMembersNotPermitted, profile cached per room epoch). pnm rooms put takes
  --kind, --reply-to and --react/--to, sets writtenAt where the profile permits it, and prints
  the `pnm rooms profile set --record-members` fix on a refusal; pnm rooms read reads a batch
  through the VTA; get/list/put default to get/0.3, list/0.6 and put/0.5 with fallback.

- **rooms**: Record kinds, replies and image previews at the VTA — serve rooms/keys/seal/0.3 and act/0.11, carry recordMembers ([#2449](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2449))

The first stage of trust-tasks-tf #1027: a record says what it is to a
  reader (kind), what it answers (inReplyTo), when it was written and edited
  (writtenAt, editedAt), and a file can carry an image's width, height and
  preview. A room's profile lists which of these its writers may use
  (RoomProfile.recordMembers).

  Pinned in vti-specs-rooms beside the versions already pinned:
  rooms/keys/seal/0.3, rooms/keys/act/0.11, rooms/records/put/0.5,
  rooms/records/list/0.6, rooms/records/get/0.3, rooms/keys/browse/0.4 and
  rooms/keys/read/0.2. Every bundle referencing rooms/_shared was re-vendored:
  #1027 changed SealedRecordBody, RoomProfile and FileManifest in place.



## [0.81.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.80.0...vta-sdk-v0.81.0) — 2026-11-04


### Added

- **boards**: Closing a board ends its voting; delete closed boards, keeping tombstones for a set retention (VTI-BRD-005 – 008) ([#2444](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2444))

Closing a board (open → closed, or straight to archived) now ends the
  voting on it (VTI-BRD-006): each idea's election open for voting is
  closed early, so its count is final; one not yet open, or not yet
  registered, is cancelled and its idea not selected; one whose manifest
  does not allow closing early runs on, and the close answers which
  (`closing.runningToClose`). The board is stored closed first; each end
  is recorded on its election (`ElectionRecord::pending_end`) before the
  ballot box is asked, asked at once in the background, and retried by
  the elections sweeper — its one retry owner — until answered. The
  facilitator's request never waits for the ballot box. A closed board
  opens no election (VTI-BRD-005). Every board election is opened with
  `allowEarlyClose: true`, and a template stating `false` is
  `templateInvalid` (VTI-BRD-030); the console and `cnm boards init`
  starter templates allow it.

  `vtc/boards/delete/0.1` (VTI-BRD-007, VTI-BRD-008): vtc.boards.manage
  unqualified and a step-up bound to the request, spent only after every
  check passed; a board that is open is `notClosed`, one with an election
  still running `electionsRunning`. Audited before anything goes. Removes
  the board, its ideas and notes, and each election's record and ticket
  rows; each election keeps a `Tombstone` — identifier, manifest digest,
  kept board heads, never title, roll or tickets — for
  `[boards] tombstone_retention` (days, default 365; 0 keeps none;
  "forever"). The sweeper removes tombstones past their retention.

  - cnm: `boards delete <id> --reason`, `boards close` prints how the
    voting ended; refusals print the fix (close first, which elections
    run, the passkey gesture).
  - console: "Close and end voting", the closing summary in the toast,
    and "Delete board" (closed boards, board managers only) with the
    title typed, a reason, and the bound passkey gesture.
  - vtc-client: `boards_delete`. vta-sdk: the delete schemas in OpenAPI.
  - Pins vtc/boards/delete/0.1 and the updated vtc/boards/update/0.1.
  - docs/03-vtc/boards.md: closing, archiving, deleting, retention.

- **discovery**: Answer trust-task-discovery 0.4 and advertise the expiry horizon ([#2437](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2437))

The VTA, the VTC and the witness answer trust-task-discovery/0.4
  (trust-tasks-tf #1030, trust-tasks-rs 0.37.2). Its acceptance window carries
  the thirty-day expiry horizon up to which a stated expiresAt is honoured
  (VTI-OPS-028), so a sender can state an expiry within it instead of issuing a
  new attempt every max_age (VTI-TRN-047).

  AcceptanceWindow gains expiry_horizon. VTI_ACCEPTANCE_WINDOW sets it to
  EXPIRY_HORIZON, and freshness_policy applies it, so the advertised horizon is
  the applied one by construction. Each node's test reads the horizon back out
  of its own answer and checks it against the spine's policy.

  The superseded 0.3 is still answered, with the same list and a window without
  the horizon, for the clients that still ask it (the SDK, the console and the
  git-ns bridge probe).



## [0.80.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.79.0...vta-sdk-v0.80.0) — 2026-11-04


### Added

- **vtc-service**: Community boards — members propose ideas and leave notes, each accepted idea is its own election (VTI-BRD-001 – VTI-BRD-080) ([#2420](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2420))

* build(vti-specs-vtc): pin vtc/boards/*/0.1

  The thirteen Community Boards tasks (VTI-BRD-001 – VTI-BRD-080): create, update, list and show a board; propose, update, withdraw, decide and select ideas; add, list, withdraw and hide notes. Resolved against a local build of dtgwg-trust-tasks-tf feat/vtc-boards — re-pin against trusttasks.org once that publishes.

- **vta**: Collection for the principal's identifiers — claims, the collector, collection by default off (VTI-NTF-080 – 093) ([#2421](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2421))

* feat(vti-specs): pin vta/collection/{claim,release,list} 0.1

  From trustoverip/dtgwg-trust-tasks-tf#1023 and #1024: a client's
  collection claim on a persona DID, its release, and the listing of who
  collects for each of a context's identifiers (VTI-NTF-080 – VTI-NTF-093).



### Changed

- **vtc-service**: Wallet sign-in (auth/oob/*) as the vti-oob-server crate ([#2425](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2425))

* refactor(vtc-service): wallet sign-in (auth/oob/*) as the vti-oob-server crate

  The auth/oob key-grant flow (a wallet approving a browser's key K_b)
  moves out of vtc-service into a new workspace crate, so the VTN service
  can serve the same flow instead of a copy.

  The crate owns the request store and compare-and-set, the claim and
  decision clocks, the redeem long poll and its caps, the did:key precheck
  (T21), the carried-document checks (T7, T15) and the check order of
  request, claim, prove, respond, redeem and cancel. A host implements
  OobHost: records keyspace, DID, origin and name, step signer,
  carried-proof verifiers, accepted-id record, a per-audience gate at three
  fixed points, signingScope, audit, and redeem's completion. Audiences
  are the host's associated type, and the default is never stored or
  signed, so VTC rows and signatures are byte for byte unchanged. The
  generic half of delegated signing (scope match, exclusions, record,
  armed over the host's row and liveness) moves too.

  vtc-service keeps SessionAudience, the member and admin gates,
  PORTAL_SIGNING_SCOPE, the audit events, session and cookie minting, its
  delegation row, the session liveness check, and the DID-document checks.
  Behaviour is unchanged. Every existing test passes unmodified.



## [0.79.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.78.0...vta-sdk-v0.79.0) — 2026-11-03


### Added

- **vetting**: Recover or reset a lost hidden-vetting key (pcs-binding/show, pcs-binding/reset, vta/pcs/vetter/recover) ([#2406](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2406))

* feat(vtc): recover or reset a lost hidden-vetting key (pcs-binding/show, pcs-binding/reset)

  A vetter is bound to the PCS identifier of their first enrolment, and a
  second identifier is refused with pcs-root:identifierRebound. The binding
  was never cleared, so a vetter whose key was lost was locked out of hidden
  vetting for as long as they stayed a member; revoking and re-granting the
  role did not help.

  - vtc/vetting/vetters/pcs-binding/show/0.1: a member reads their own
    binding (identifier, enrolled labels, any pending reset), so their client
    can recover the matching key. Membership is the entitlement;
    notAMember otherwise.
  - vtc/vetting/vetters/pcs-binding/reset/0.1: an administrator holding
    vtc.vetting.manage (as vetters/grant) resets a member's binding with a
    reason. Idempotent; notBound for a member who never enrolled. Audited as
    HiddenVetterBindingReset, never with the identifier.
  - Enrolment after a reset: the recorded identifier cancels it
    (HiddenVetterResetCancelled); a new one is refused (identifierRebound)
    while any label the old one enrolled under is live, judged at each
    request against the caller's configuration and the stored one under the
    enrolment lock, and bound once none is (HiddenVetterRebound) with its
    labels afresh. The old labels are retired on the record.
  - vtc/vetting/hidden/publish refuses to make a retired label live again,
    checked before the consent gate and again under the enrolment lock
    before the write. publish/0.1 declares no code for it, so it is a
    validation refusal.
  - Admin console: a "Reset a hidden-vetting key" card under Vetting ->
    Vetters, shown when discovery lists the task.
  - EnrolmentRecord gains optional reset and retiredLabels members; rows
    without them read and write as before.

  The two specifications are pinned from a locally built registry ahead of
  their publication; trust-tasks.lock records that registry until they are
  re-pinned against trusttasks.org.

- **notifications**: Deposit to the VTA, a community's received notifications and relay decision, and four fixes (VTI-NTF-005, 034, 041, 047, 054 – 056, 070 – 074) ([#2405](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2405))

* feat(vti-specs): pin vta/notifications/deposit 0.1 and vtc/notifications/{list,show,relay} 0.1

  From trustoverip/dtgwg-trust-tasks-tf#1017: the client's hand-over of a
  notification received for a persona DID (vti-specs-vta), and a
  community's administrators' view and relay decision (vti-specs-vtc).
  notifications/notify and relay 0.1 changed in prose only; their pinned
  digests are unchanged.

- **notifications**: Notify/relay, the VTA's held notifications and the election notice (VTI-NTF-001 – 063) ([#2397](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2397))

* feat(notifications)!: notifications/notify + relay, the VTA's held notifications, and the election notice to a member party (VTI-NTF-001 – 063)

  Implements the Notifications chapter of the VTI specification
  (dtgwg-vti-spec #91, VTI-NTF-001 – 063, Appendix G `election`) over the
  tasks pinned from dtgwg-trust-tasks-tf #1012: notifications/notify/0.1 and
  notifications/relay/0.1 (vti-specs-core), vta/notifications/{list,show,
  dismiss}/0.1 (vti-specs-vta).

  - vta-sdk: `notifications::verify_delivery` -> `VerifiedDelivery`, the one
    way to a notification's members: every layer's type and pinned schema,
    each proof over the JSON as received as its own issuer, each forwarded
    document addressed to the relay carrying it, at most four relays,
    `relayable` honoured (VTI-NTF-042). TASK_* constants, retry_safety
    (notify/relay/dismiss RetrySafe, list/show ReadOnly), typed and `_json`
    client methods for list/show/dismiss.
  - VTA: notify/relay are counterparty tasks (zero-authority claim for a
    sender the ACL does not know); the stated acceptance policy
    (`[notifications]`: an ACL entry, an issuer of a membership credential or
    a party of a relationship credential held in the context, `accept_from`,
    `accept_any`) counts the delivering relayer, never the originator
    (VTI-NTF-030/031); one record per (addressee, originator, notificationId),
    higher revision replaces, dismissal kept (VTI-NTF-022); the same receipt
    whatever was done (VTI-NTF-023); bounds per originator and deliverer
    (VTI-NTF-033); held per context in the new `notifications` keyspace
    (backed up), listed/read/dismissed only with standing there
    (VTI-NTF-050 – 052); lapsed records swept after `retain_lapsed_days`.
  - VTC as originator: an election under a credential roll naming a member
    party is notified to that party once registered and withdrawn (higher
    revision) if cancelled or closed before voting closes (VTI-NTF-060/061);
    the notice is recorded before it is sent and queued on the durable member
    push by the election sweeper, its one sender.
  - VTC as recipient and relayer: notify/relay on the open door, verified and
    held by its stated policy in its own `notifications` keyspace (backed up);
    a relay engine that refuses a decision which has not acknowledged what
    the relay discloses (VTI-NTF-046), relays the document exactly as
    received to every member, keeps whom it relayed to until the period ends
    (30 days without one) and relays every later revision, withdrawals
    included, to them (VTI-NTF-044). No remote surface for the relay decision
    yet: the specification defines no administrator task for it.
  - pnm: `pnm notifications list|show|dismiss`.

- **voting**: Credential rolls proven at the ticket claim, and elections shown only to whom they concern (VTI-VOT-015 – 018, VTI-VOT-025 – 029) ([#2395](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2395))

* build(specs): pin the credential-roll and election-privacy task versions

  voting/_shared/0.4 and every task carrying it (dtgwg-trust-tasks-tf #1008,
  #1010, #1011): voting/election/register/0.4, show/0.4;
  vtc/elections/create/0.5, show/0.6, list/0.5, tickets/issue/0.3;
  vta/pcs/voter/register/0.5, voter/read/0.6, vote/0.4, vote-encrypted/0.5,
  trustee/{deal,justify,keys}/0.5, enrol/0.4, read/0.4. Older versions stay
  pinned.



### Fixed

- **vta-sdk**: Do not treat missing host-cleanup evidence as an empty failure list ([#2407](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2407))

`host_cleanup_failures` read a `vta/contexts/delete:hostCleanupFailed`
  refusal whose `details.hostCleanupFailures` was absent, empty or malformed
  as `Some(vec![])`, so the CLI showed "0 DID(s)" and still offered to retry
  with `abandonHostCopies`. Nothing earlier checks those details: a
  `VtaError::Rejected` carries them as sent, and the generated error-code
  tables do not hold the code's `detailsSchema`.

  `host_cleanup_refusal` now classifies the refusal as `Evidenced` (one or
  more entries with non-empty `did` and `reason`, and `server` non-empty when
  present) or `Unreadable { why }`. It matches the exact declared code only,
  never a `taskFailed` that reads the same. `host_cleanup_failures` is
  deprecated and returns `None` for an unreadable refusal.

  The CLI offers the abandonment only for an `Evidenced` refusal, still behind
  its own confirmation, which `--yes` never answers. An `Unreadable` refusal is
  reported with the reason and the plain retry command. A success carrying
  `deleted: false` is no longer printed as "Context deleted": the
  specification says a consumer must not report the deletion as done on the
  response status alone.



## [0.78.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.77.1...vta-sdk-v0.78.0) — 2026-11-02


### Added

- **voting**: TextReleaseThreshold may be as low as 1, disclosed below 10 (VTI-VOT-065) ([#2379](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2379))

* build(specs): pin voting/election register+show 0.3, vta/pcs voter/vote/trustee next versions, vtc/elections create 0.4 + show 0.3

  The voting/_shared/0.3 manifest lets textReleaseThreshold be as low as 1
  (VTI-VOT-065); every task carrying the manifest moves a version. The old
  versions stay pinned; their bundles take the registry's deprecation note.

- **vtc**: Archive, unarchive and remove a community-owned data room ([#2380](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2380))

A community could create, describe and staff a room it owns, but never close
  or remove one. This adds the owner's lifecycle beside the host's computed one,
  stored on the owner's record: active -> archived (readOnly | noAccess) ->
  removalScheduled -> purging -> removed
  (vtc/rooms/community/{archive,unarchive,remove}/0.1,
  vtc/rooms/community/removal/cancel/0.1).

  - readOnly freezes the host record (vti_rooms::Room::frozen_at): the host
    refuses every task but a read, except the owner's own Admin acts. Open
    offers are withdrawn.
  - noAccess, and every removal, resets the room: one `room` withdrawal through
    rooms/owner/revoke, the only withdrawal a private room's host applies.
    Admitted members become `suspended`. The community's own credentials are
    re-issued after the second the reset falls in, because a credential whose
    validFrom is before revokedAt is withdrawn. The reset is recorded as a
    pending change before it is asked for, and rooms::community_lifecycle (the
    one retry owner) finishes it; a reset the host accepted is never repeated.
  - Unarchiving restores suspended members with fresh credentials (same actions
    and expiry), delivered as an offers/list renewal.
  - Removal only from archived, with a grace period (default 30 days,
    `[rooms.community] removal_grace_days`) or at once. The purge deletes host
    rows, every blob (including moved copies), usage, the storage assignment,
    group bindings and the served DID log; it asks the VTA to delete the DID (a
    SHOULD, reported and never holding the purge); and it keeps a tombstone.
  - get/list 0.4 carry `status`, members/list 0.2 and memberships/list 0.2 the
    `suspended` state, and members/add 0.2 refuses `wrongState`. The 0.3 and 0.1
    reads stay served: purged rooms are hidden from them, and a suspended
    admission reads as admitted. members/add 0.1 is no longer served.
  - The VTA serves rooms/keys/act 0.10, which adds memberships/list 0.2.
    vta-sdk and pnm move to it.
  - cnm rooms archive|unarchive|remove|cancel-removal, list --state; the admin
    console's state chips, filter, Lifecycle card and dialogs (remove requires
    typing the room's label); the member portal's room-state wording.



## [0.77.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.77.0...vta-sdk-v0.77.1) — 2026-11-01


### Added

- **vta-sdk**: Voter tasks in JSON forms that carry signed documents byte for byte ([#2371](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2371))

The typed pcs_voter_* / pcs_vote* methods round-trip through generated
  structs holding timestamps as chrono DateTimes: a manifest published with
  `.000Z` reaches the VTA as `Z`, another manifest with another digest, so
  the ticket is refused (VTI-VOT-001 depends on both sides digesting the same
  manifest). Signed reads and casts coming back are re-serialised the same way.

  Adds pcs_voter_{read,register,accept,receipt}_json and pcs_vote{,_encrypted}_json,
  schema-checked like the typed forms, and notes the hazard on the typed ones.
  pnm drops its private raw dispatch and uses them. A loopback test in
  vta-service pins both: the JSON form sends the manifest as given, the typed
  form rewrites it.

- **vtc**: Refuse a join submission from a current member at submit ([#2360](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2360))

A join request from a DID already in the community's ACL was accepted, queued
  for review, and refused only when an administrator approved it (the admit
  effect's duplicate-ACL guard). The administrator spent a review on a request
  that could never be admitted, and the applicant was never told to sign in.

  submit_inner now refuses it before anything is stored, answering
  vtc/join-requests/submit:alreadyMember — consumer-minted under SPEC.md §8.5 like
  requestAlreadyOpen, listed in the error-code census, and exported from vta-sdk
  as JOIN_REQUEST_SUBMIT_ERR_ALREADY_MEMBER. "Current" means ACL-present, as for
  invitations: a departed member may apply again.



## [0.77.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.76.0...vta-sdk-v0.77.0) — 2026-10-30


### Added

- **vta**: Serve vta/webvh/dids/update/1.1 — list or remove an existing log's did:scid alias ([#2354](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2354))

* feat(vta)!: serve vta/webvh/dids/update/1.1 — list or remove an existing log's did:scid alias

  Every did:webvh log is also `did:scid:vh:1:<scid>`; the two forms are one
  subject only while the did:webvh document lists
  `did:scid:vh:1:<scid>?src=<source>` in `alsoKnownAs` (VTI-KEY-164).
  create/1.2 lists it at creation. update/1.1 (trustoverip/dtgwg-trust-tasks-tf#992)
  adds `scidAlsoKnownAs` so an operator can list or remove it on a log that
  already exists, without building the DID URL or sending a whole document.

  VTA (one handler serves 1.0 and 1.1; 1.1 extends 1.0):
  - `<source>` derived by `vta_sdk::did_scid::scid_forms` (`:` -> `/`,
    percent-encoding kept), applied to `document` or the current document.
    `true` appends unless listed and replaces a stale `src` in place; `false`
    removes every did:scid entry for the SCID.
  - `scidAliasRequired` when the VTA presents the identity as its did:scid
    (VTI-KEY-166): the `presented` flag create/1.2 records on the did:scid
    identity (`webvh_store::ScidIdentity`), or `vta_did` being this log's
    did:scid. Also refuses a supplied `document` that drops the alias, under
    1.0 too (as a validation error).
  - `noChange` when the resulting document and parameters equal the latest
    entry's: nothing published, no rotation.
  - Otherwise a document change: publishes and rotates the update key, so the
    task stays Destructive. The response reports `scidAlsoKnownAs` and
    `scidDidUrl`; 1.0 and rotate-keys responses are unchanged.
  - The did:scid identity record follows the published document, so the
    did:scid DID addresses the log exactly while the alias is listed.

- **rooms**: Files in open rooms — serve rooms/records/put/0.4 and rooms/keys/act/0.9 ([#2348](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2348))

An open room could hold notes and nothing else: a file's manifest only
  travelled inside a sealed body, and its key could only be derived from a
  storage key an open room does not have. rooms/records/put/0.4
  (trust-tasks-tf #987) puts the manifest in cleartext.file, with the random
  key its blob is sealed under in fileKey; rooms/keys/act/0.9 ([#990](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/990)) adds put
  0.4 to the closed table a member's VTA completes.

  Hosts (room-host, vtc-service, through vti-rooms):
  - Serve rooms/records/put/0.4 beside 0.3. The cleartext, file included, is
    stored and served as received (Host item 13).
  - On an open room, refuse as malformedRequest a record whose blobs is not
    exactly [cleartext.file.blobRef], or whose file has no fileKey — before
    blobNotFound and before anything changes (Host item 12). 0.3 is unchanged.



## [0.76.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.75.0...vta-sdk-v0.76.0) — 2026-10-30


### Added

- **vtc**: Move a community role with vtc/members/role/set/0.1 and stop serving acl/change-role/0.1 ([#2347](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2347))

* feat(vtc)!: move a community role with vtc/members/role/set/0.1 and stop serving acl/change-role/0.1

  The community-role move (member, moderator, issuer, admin, custom roles) is
  now `vtc/members/role/set/0.1`; `acl/change-role/0.1` is no longer served,
  sent or pinned. `acl/change-role/0.2` still moves the administrative role.

  The handler makes the specification's checks 1-7 in order, each with its
  declared code: vtc.roles.assign (permissionDenied), no self-move in either
  direction (VTI-OPS-050, VTI-ACL-052), notFound, roleNotRecognized
  (details.offendingRole) / roleNotAssignable (`application` onto or off),
  stateMismatch (details.currentRole), the requester covering the entry
  (VTI-ACL-050), and fromRole == toRole answered `changed: false` with no
  gesture and no write (SPEC 7.2).

  The role-change ceremony carries items 8-18: authority follows the role
  only where it is exactly the one the current role implies;
  delegationExceedsGranter (axes); lastRoleAssigner checked before the policy
  and again under the write's lock (VTI-APV-009); the policy sees whether the
  move confers or withdraws authority and may not choose a different role
  (deniedByPolicy); the bound step-up and parked consent (VTI-OPS-051,
  VTI-APV-018/019); the compare-and-swap re-checked under LAST_ADMIN_LOCK
  (item 14); the role credential returned as roleVac; and a new
  CommunityRoleSet audit event (from/to, authority before/after, approval,
  action id, reason).

  The response is the generated type: subject, role, previousRole, changed,
  approval, entry (AclEntry 0.2) and roleVac. vtc-client's acl_change_role
  becomes members_role_set; `cnm access change-role` and the admin console
  send the new task. Approver summary templates are added for the new task
  (server and console pins); the 0.1 templates stay for history.

- **auth**: Answer step-ups with auth/step-up/approve-response/0.7, and stop serving 0.4 and 0.6 ([#2346](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2346))

Every step-up answer moves to approve-response 0.7
  (trustoverip/dtgwg-trust-tasks-tf#983). A user-verified WebAuthn assertion
  by the approver's own registered passkey is evidence on its own, so the admin
  console answers unsigned. A delegated key's proof never counts as the
  approver's. A didSigned or approverSigned answer, and every denial, still
  needs the approver's own proof.

- **specs**: Generate the Trust Task wire types VTI pins, with trust-tasks-build ([#2340](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2340))

* feat(specs): generate the Trust Task wire types VTI pins, with trust-tasks-build

  trust-tasks-rs 0.36 deprecates every prebuilt trust_tasks_rs::specs module.
  Five new crates generate the versions VTI uses instead:

  - vti-specs-rooms, vti-specs-vta, vti-specs-vtc, vti-specs-core: each
    build.rs runs trust-tasks-build (.index(true)) over its own
    trust-tasks.lock and vendored bundles. Each version is pinned in exactly
    one crate, so a type is the same type across the workspace. rooms stands
    alone so vti-rooms-wasm compiles nothing else.
  - vti-specs: re-exports every family at its trust_tasks_rs::specs path and
    merges the four Type URI indexes (type_index::lookup) into a drop-in
    schema_index, plus is_pinned. Framework specs fall through to
    trust_tasks_rs::schema_index.
  - vta-sdk re-exports it as vta_sdk::specs.

  664 versions are pinned: every version module the workspace names, plus the
  Type URIs it sends or serves as strings (registry/*, did-management/*,
  push/provision, ...).

  spec_pin_census in vta-service and vtc-service fails on a dispatched,
  served, sent or TASK_* Type URI no crate pins: an unpinned URI answers None
  from the index, and the gates that read None as nothing to check fail open.

  Nothing moves to the new crates yet; the import rewrite follows.

- **rooms**: Rooms/owner/group/remove 0.4 for attributed and private rooms ([#2337](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2337))

The VTA serves `rooms/owner/group/remove/0.4` (trust-tasks-tf #975), one
  version that removes a member from either sealed tier, and no longer serves
  0.1 or 0.3. trust-tasks-rs 0.36.2 marks both superseded by 0.4, and no client
  outside VTI sends them.

  - Attributed room: unchanged from 0.3. The member's credentials are withdrawn
    at the host first (the room's next revocation list, signed with
    `signingKeyId`), then the leaf is removed and the room advances. The
    response now carries `withdrawn: true`. A request naming no
    `signingKeyId` is refused `noSigningKey` (item 2).
  - Private room: the leaf is removed and the room advances. No revocation list
    is built, signed or sent, `signingKeyId`, `mirrors` and `until` are not
    needed, and the response is `{roomId, member, withdrawn: false, epoch}`
    (items 4 and 10). `privateRoom` is no longer declared.
  - Pending-removal settlement (item 8) is unchanged. A private room's removal
    now settles an earlier one with its own `earlierRemovalRefused`, where 0.1
    answered `hostRefused`. A pending removal with no list is settled by its
    epoch alone (item 8.3).



### Changed

- **specs**: Take every Trust Task wire type from the generated vti-specs crates ([#2343](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2343))

Every `trust_tasks_rs::specs::<family>` path becomes `vti_specs::<family>`
  (`vti_specs_rooms::rooms` in vti-rooms, which stays wasm-light), and every
  `trust_tasks_rs::schema_index::*` call becomes `vti_specs::schema_index::*`,
  which answers for exactly the versions the vti-specs-* locks pin. The
  framework's own specs are re-exported from vti_specs unchanged.

  No crate turns a trust-tasks-rs spec family on any more: the workspace
  compiles none of the deprecated prebuilt modules, only `validate`.

  The generated types are the same generator's output at the same module paths,
  but they are distinct Rust types from the prebuilt ones: a downstream crate
  that passes a `trust_tasks_rs::specs` value into a vta-sdk API must move its
  import to `vta_sdk::specs` (a find-and-replace).

  CLAUDE.md's rule now points at the generated crates and says how to pin a
  version; the SPEC FAMILIES notes in Cargo.toml are replaced.

- **rooms**: Serve and send only the current rooms/* and vtc/rooms/* versions ([#2335](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2335))

The VTA serves rooms/keys/act 0.8 and rooms/keys/browse 0.3 only; the room
  hosts (room-host, vtc-service) serve rooms/records/put 0.3, records/list 0.5,
  info 0.3 and epoch/chain 0.2 only; the VTC serves vtc/rooms/offers/list 0.4
  only. The VTA's own requests to a host (browse, catch-up, anchor, the room's
  profile, group add/remove) send only those versions, with no fall-back for a
  host that predates them.

  pnm-browser-plugin sends only current versions since its cut-over
  (#384-#387); openvtc, vti-rooms-wasm and vta-mobile-core send no superseded
  room version.

  Kept, with a one-line #[allow(deprecated)] reason each:
  - rooms/owner/group/remove/0.1: 0.3 refuses a private room and points it at
    0.1; no successor yet (spec gap).
  - rooms/keys/act/0.8's own closed table (Recipient item 1) still names
    superseded host-bound versions and vtc/rooms/offers/list 0.1-0.3; the VTA
    completes them rather than diverge from the specification.

  Removed public API: vta-sdk TASK_ROOMS_KEYS_ACT_0_1, TASK_ROOMS_KEYS_ACT_0_5,
  TASK_ROOMS_KEYS_BROWSE_0_1; vti-rooms ROOMS_RECORDS_PUT_TYPE,
  ROOMS_RECORDS_PUT_V2_TYPE, ROOMS_RECORDS_LIST_TYPE, ROOMS_EPOCH_CHAIN_TYPE,
  ROOMS_INFO_TYPE, blob_tasks::{info, put_v2_blobs, INFO_TYPE, PUT_V2_TYPE} and
  the Payload impls of PutRecordBody, ListRecordsBody and ChainBody; vtc-client's
  re-export of ROOMS_RECORDS_LIST_TYPE.

- **vta**: Serve and send only vta/contexts/delete/1.1 ([#2332](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2332))

* refactor(vta)!: serve and send only vta/contexts/delete/1.1

  vta/contexts/delete/1.0 is superseded by 1.1 (trust-tasks-tf #967). The
  VTA now dispatches only 1.1 and the SDK sends only 1.1:

  - `VtaClient::delete_context` sends 1.1 with `abandonHostCopies: false`,
    so a host copy that cannot be confirmed removed is refused
    (`vta/contexts/delete:hostCleanupFailed`) with nothing deleted, instead
    of being dropped silently as the 1.0 call did.
  - `delete_context_with_outcome`, `TASK_CONTEXTS_DELETE_1_0` and the
    hand-written 1.0 payload `DeleteContextBody` are removed; use
    `delete_context_settling_hosts`.
  - `pnm`/`cnm contexts delete` no longer falls back to 1.0.
  - retry_safety, the conformance sweep, the error-code census baseline,
    the deprecation-table fixture, the vta-mcp guard test and the docs follow.

  The offline break-glass `vta contexts delete` keeps the report-after
  host-copy policy, which is no longer a wire contract.

- **vtc**: Approve-response 0.4 only for the console's unsigned answer; drop the unused acl/revoke 0.1 OpenAPI wrapper ([#2333](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2333))

The superseded auth/acl Trust Task versions, narrowed to what still needs
  them.

  auth/step-up/approve-response/0.4 (superseded by 0.6). The VTC now hears 0.4
  only as the admin console's unsigned session-passkey answer. Every signed
  answer — a member's step-up passkey beside their own proof, a refusal, a
  wallet's approver statement — is 0.6, and a signed 0.4 is refused with a
  pointer to 0.6. The 0.4 document is checked against 0.4's schema and then
  handled as the 0.6 payload it is wire-identical to, so
  `bound_step_up::approve` and everything past the door read 0.6 only. The
  console's Decline now sends 0.6.

  0.4 itself stays: approve-response 0.5 onward require the approver's own
  assertionMethod proof, and the console holds only a delegated key, which
  auth/signing-key/enroll/0.2 item 7 refuses as an approver's attestation. The
  console's unsigned answer has no successor in the specification yet.

  acl/change-role/0.1 (superseded by 0.2) stays as the community-role door,
  as #2323 kept it: 0.2 moves an AclEntry 0.2's administrative role, and the
  community role (member <-> admin, role-VAC re-mint, promotion serialisation)
  has no 0.2 task. Its uses now carry a per-item #[allow(deprecated)] naming
  that gap.



### Fixed

- **voting,witness,persona**: Board read at voting/board/read 0.2, witness evidence at witness/session 0.2 only, the persona timeline answer at 1.1 ([#2334](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2334))

trust-tasks-rs marks voting/board/read/0.1, witness/session/0.1,
  witness/session/submit/0.1 and persona/profile/timeline/1.0 superseded.
  Every party to each is in this workspace or has already moved, so each moves
  to its current version alone.

  voting/board/read 0.1 -> 0.2. A lifecycle entry's (opened, closed,
  closedEarly, cancelled) instant is `occurredAt`, as voting/_shared/0.2 and
  its CONVENTIONS §1 name it, not `at`.
  - The ballot box writes lifecycle entries with `occurredAt`, serves
    board/read at 0.2 only (0.1 is `unsupportedVersion`), and reads
    `occurredAt` when it replays its journal.
  - The VTC sends board/read at 0.2; the auditor (vti_voting::audit and its
    encrypted levels) reads `occurredAt`.
  - A leaf hash is over the entry's member names, so an entry journalled with
    `at` cannot be renamed without changing the board. Like a 0.1 manifest
    ([#2317](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2317)) it is refused by name: the ballot box will not restore a journal
    holding one, and the auditor reports it as unreadable rather than as
    "voting opened before votingOpensAt". Finish or cancel open elections
    before upgrading.

  witness/session 0.1 and submit 0.1. vti-witness and the VTA already serve
  only 0.2 ([#2147](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2147)), and openvtc main sends 0.2. The VTC no longer pairs outcome
  evidence from a 0.1 session with a submit/0.1 response: such evidence pairs
  with nothing.

  persona/profile/timeline 1.0 -> 1.1. The SDK already sent 1.1 but parsed the
  answer as the 1.0 response, whose events require `at`; a 1.1 answer names it
  `occurredAt`, so it failed to parse. `VtaClient::persona_profile_timeline`
  now returns the 1.1 response.

- **step-up**: One approve-request version, 0.5, across the VTA, the VTC and the mobile approver ([#2327](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2327))

`auth/step-up/approve-request` was minted at three versions: the VTA at 0.2
  (a hand-built JSON payload), vtc-service at 0.4 (inline in a refusal) and the
  did-hosting RP at 0.5. An approver therefore had to read all three, and
  vta-mobile-core read only 0.1 and 0.2 — so it could answer the VTA but not
  the RP or the VTC.

  - vta-service mints 0.5, built through the generated
    `approve_request::v0_5::Payload` and its schema check (as vtc-service
    already does) rather than a hand-written `json!`; the type URI comes from
    `<Payload as trust_tasks_rs::Payload>::TYPE_URI`. On the wire:
    `acceptableEvidence` -> a required `accepts`, `ttl` -> `ttlSeconds`;
    `sessionId` is still sent, since this is a session step-up.
  - vtc-service's inline request moves 0.4 -> 0.5 (`ttl` -> `ttlSeconds`).
    `bound_step_up::ApproveRequest` is now the 0.5 payload, hence `!`.
  - vta-mobile-core's `parse_step_up_request` accepts 0.5 only, matched
    exactly, and reads `accepts`. `approverSigned` is surfaced as
    `approver-signed` rather than dropped. The UniFFI record keeps its shape: a
    request that names no session (0.5 makes `sessionId` optional) surfaces an
    empty `session_id`, the convention `stepup`'s response draft already reads.
  - The VTC console reads `accepts` only (the 0.3 `acceptableEvidence`
    fallback is gone) and shows `ttlSeconds`.

  The browser wallet cuts over with this: pnm-browser-plugin matches the
  agent's request at 0.2 today and moves to the single 0.5 pin it already
  holds for the RP.



## [0.75.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.74.0...vta-sdk-v0.75.0) — 2026-10-28


### Added

- **vta**: Speak AclEntry 0.2 — acl/*/0.2 and acl/list/0.3 ([#2324](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2324))

The VTA moves its ACL surface to AclEntry 0.2 (`acl/_shared/0.2`), where every
  authority axis is explicit, and stops serving acl/{grant,show,update,
  change-role,revoke}/0.1 and acl/list/0.1. `operations::acl_v0_2` maps each
  0.2 value onto the stored (role, contexts) model and refuses the ones the
  store cannot hold (`act: all` on a non-admin, `act: none` on admin →
  invalidActScope) rather than approximating them. change-role carries the act
  scope across unchanged; update never narrows act (revoke {kind: act} does);
  list/0.3 pages with signed, filter-bound cursors and honours role,
  subjectPrefix and capability. RETIRED_TASK_TYPES moves approval rules naming
  the 0.1 URIs to their successors at boot.

- **vta**: Finish deleting a context whose DID host is gone (vta/contexts/delete/1.1) ([#2320](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2320))

* chore(deps)!: trust-tasks-rs 0.36, affinidi-tdk 0.36, affinidi-messaging-sdk 0.44, mediator 0.48

  One trust-tasks-rs in the graph again, at 0.36.1 — the first release
  carrying vta/contexts/delete/1.1 (trust-tasks-tf #967). TDK moved in
  lockstep (affinidi-tdk-rs #978: affinidi-tdk 0.36, affinidi-messaging-sdk
  0.44) and so did the mediator (affinidi-messaging-mediator #46, released as
  0.48.0: test-mediator, mediator-admin, mediator-tui).

  trust-tasks-rs 0.36 emits trust-task-error/0.6, which adds the
  unsupportedExtension and indeterminate standard codes (framework 0.7,
  SPEC §8.3). Both services' framework_error_type_uri() move to 0.6 so an
  unrouted refusal speaks the same version as a routed one — the drift
  unrouted_and_routed_errors_agree_on_the_type_uri exists to catch — and the
  fixtures standing in for this workspace's own refusals follow, keeping
  one error version in vtc-service's binding census. Fixtures for foreign
  peers (a DID host) keep 0.5: a consumer still accepts it (SPEC §5.2).
  vta-sdk and the admin console recognise any trust-task-error/ version.

  0.36 also marks every prebuilt spec module deprecated in favour of
  trust-tasks-build. The workspace already allows `deprecated`;
  vta-external, vti-vetting-pcs and vta-persona did not inherit the
  workspace lints, and now do.

- **auth**: Serve only the current passkey invite, approver invite, passkey revoke and login versions ([#2321](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2321))

The VTC now serves:

  - auth/passkey/enroll/invite/0.3 (was 0.2) and
    auth/step-up/approver/invite/0.2 (was 0.1): the invite lifetime is
    `ttlSeconds`, not `ttl`. Nothing else in either payload moved.
  - auth/passkey/revoke/{start,finish}/0.2 for an administrator's own
    session (login) passkeys too, which were still on 0.1. One Type URI
    now serves both purposes: start resolves the credential among the
    subject's session and step-up credentials, and finish routes the
    handle back to whichever started it. For a session credential, per
    0.2: lastCredential is refused at start before a challenge is issued
    (and re-checked at finish), the handle is bound to its producer
    (another producer's handle is revocationNotFound), the assertion must
    carry the UV flag, and the response carries `subject` and
    `purpose: "session"`. An administrator naming another administrator's
    session passkey as `subject` is notAuthorized: a login passkey is
    revoked only by its owner on this door.

  The VTA's REST passkey-login routes declare only
  auth/passkey/login/{start,finish}/0.2; the 0.1 constants are removed
  from vta-sdk (TASK_AUTH_PASSKEY_LOGIN_{START,FINISH}_0_1). The routes
  never read `purpose`, the only member 0.1 spelt differently
  (`step-up` vs `stepUp`), so no wire behaviour changes there. The VTC
  already served login 0.2.

  The admin console sends ttlSeconds and the 0.2 revoke URIs; openapi.json
  and wire.ts are regenerated for the revoke/finish response.

- **voting**: Register and show elections at voting/election 0.2, and serve vtc/elections create 0.3, list 0.3, show 0.2 ([#2317](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2317))

* feat(voting)!: register and show elections at voting/election 0.2, and serve vtc/elections create 0.3, list 0.3, show 0.2

  trust-tasks-rs 0.35 deprecates every superseded Trust Task version and
  withdraws each about 90 days later. Every party to an election is in this
  workspace, so all of them move to the current versions together, and the old
  ones are refused `unsupportedVersion`. Every current version is already in
  trust-tasks-rs 0.35.3.

  | Task | Was | Now | What changed on the wire |
  |---|---|---|---|
  | voting/election/register | 0.1 | 0.2 | the manifest (voting/_shared/0.2) names its instants `registrationOpensAt`, `votingOpensAt`, `votingClosesAt` |
  | voting/election/show | 0.1 | 0.2 | the same manifest in the answer |
  | vtc/elections/create | 0.1 | 0.3 | the 0.2 manifest; a parked binding election's next step expects `vtc/admin/actions/show/0.3` |
  | vtc/elections/list | 0.1 | 0.3 | `next` is `nextCursor` (0.2); items' `votingOpens`/`votingCloses` are `votingOpensAt`/`votingClosesAt` (0.3) |
  | vtc/elections/show | 0.1 | 0.2 | the 0.2 manifest |
  | vta/pcs/voter/register | 0.1 | 0.2 | the 0.2 manifest |
  | vta/pcs/voter/read | 0.1 | 0.2 | signs `vtc/elections/list/0.3` or `show/0.2` |
  | vta/pcs/vote | 0.1 | 0.2 | the 0.2 manifest |
  | vta/pcs/vote-encrypted | 0.2 | 0.3 | the 0.2 manifest |
  | vta/pcs/trustee/enrol | 0.1 | 0.2 | the 0.2 manifest |
  | vta/pcs/trustee/{deal,keys,justify} | 0.2 | 0.3 | the 0.2 manifest |
  | vta/pcs/trustee/read | 0.1 | 0.2 | an `election` read signs `voting/election/show/0.2` |

  - vti-voting reads the 0.2 manifest throughout (rules, tally, audit, the
    encrypted levels, the voter's checks).
  - vti-voting-service (the ballot box) dispatches by version: register and show
    at 0.2, every other voting/* task at 0.1, its current version. A known task
    at another version is refused `unsupportedVersion` naming the one served
    (was `unsupportedType`).
  - The VTC sends register 0.2 and serves the elections tasks above. The VTA's
    voter and trustee tasks (`vta/pcs/*`) carry the manifest too, so they move
    in the same change: a 0.2 manifest does not parse in the 0.1 task. `cnm`,
    `pnm`, vta-sdk, vta-mobile-core, vtc-client and the admin console move with
    them.
  - Action summaries: a template for `vtc/elections/create/0.3` (pointers
    `/manifest/votingOpensAt` and `/manifest/votingClosesAt`), pinned in the
    build and in the console. The 0.1 template stays so a binding election
    parked under it still renders in the history.

  **Elections registered before this build are not carried over.** A manifest's
  digest — which every ticket, cast and certification is bound to — is over its
  member names, so a 0.1 manifest cannot be re-read as 0.2 without becoming a
  different election. Rather than fail as a manifest "missing
  registrationOpensAt", every reader refuses it by name with
  `vti_voting::rules::require_current_manifest`:

  - the ballot box will not start while its journal holds such an election
    (restore fails, as for any journal entry that no longer parses), with
    "election <id> was registered under voting/election/register/0.1 … this
    build reads only the 0.2 manifest and cannot carry it over. Finish or cancel
    it on the previous release, or remove it";
  - the VTC's `vtc/elections/show` answers that election with the same message
    and its audit and decryption steps fail it the same way.
    `vtc/elections/list` still lists it.

  Finish or cancel open elections before upgrading.

- **vta**: Serve only the current vta/* and messaging/ping versions ([#2316](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2316))

The VTA and its clients move off superseded `vta/*` versions, and the VTA
  stops serving the old ones:

  - vta/did-templates/{list,create,get,update} 2.0/3.0 -> 3.1: the record's
    `createdAt`/`updatedAt` are RFC 3339 instants (`vta/_shared/0.7`). A record
    stored with integer seconds still reads.
  - vta/app-state/{put,put-many} 1.0 -> 1.1 (`created` -> `wasCreated`),
    vta/app-state/list 1.0 -> 1.1 (`limit`/`nextCursor`).
  - vta/attestation/mnemonic-export 1.0 -> 1.1, mnemonic-status 0.1 -> 0.2
    (`windowRemainingSecs` -> `windowRemainingSeconds`).
  - vta/credentials/list 0.1 -> 0.2 (`limit`/`nextCursor`).
  - vta/passkey-vms/enroll-submit 0.1 -> 0.2 (`clientDataJSON`; the REST twin
    still reads `clientDataJson`).
  - vta/services/{list,get,enable,disable,drain/list} 1.0 -> 1.1,
    {update,rollback} 1.0/1.1 -> 1.2, report 0.1 -> 0.2 (`drainTtlSeconds`,
    `handshakeTimeoutSeconds`, `drainEndsAt`, `firstSeenAt`/`lastSeenAt`).
  - vta/backup/{initiate-export,initiate-import,finalize-import} 1.0 -> 1.1,
    vta/contexts/update-did 1.0 -> 1.1, vta/webvh/dids/create 1.0/1.1 -> 1.2,
    vta/webvh/agent-name/list 1.0 -> 1.1, vta/witness/list 0.1 -> 0.2.
  - messaging/ping 0.1 -> 0.2 (`serverTime` -> `respondedAt`).

- **auth**: Serve only the current auth, audit/list, policy, task-consent and discovery versions ([#2313](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2313))

The VTA, the VTC and every client in the workspace move off superseded Trust
  Task versions of these families, and the services stop serving the old ones:

  - auth/authenticate 0.1/0.2 -> 0.3 (proxied-login members; a `principal` that
    is not the signer is refused `delegationNotRecognized`), auth/refresh 0.1 ->
    0.2, auth/revoke-session -> 0.2, auth/signing-key/enroll 0.1 -> 0.2.
  - auth/step-up/approve-response 0.1/0.2/0.3 -> 0.6 on the VTA (one typed
    handler; vta-mobile-core builds 0.6, a bound approval may carry no
    `sessionId`).
  - auth/oob/{request,redeem,claim} 0.1 -> 0.2, grant 0.1/0.2 -> 0.3, respond
    0.1 -> 0.3 (`claimClosesAt`, `decisionClosesAt`, `sessionEndsAt` as RFC 3339
    instants rather than epoch seconds), on the VTC and the member portal.
  - audit/list 0.1 -> 0.2 and policy/list 0.2 -> 0.3 (`limit`/`nextCursor`),
    policy/upsert 0.1/0.2 -> 0.3 (`created` -> `wasCreated`), on both services
    and their clients.
  - task-consent/decision 0.1 -> 0.2, trust-task-discovery 0.1 -> 0.3.

  An approval rule names its task by exact versioned Type URI, so a stored rule
  naming a version the VTA no longer serves would never match again and the task
  it gated would run ungated. `vta_policy::approvals::RETIRED_TASK_TYPES` maps
  each retired version to its successor; boot moves stored rules onto it, and the
  policy write path refuses a new rule naming a retired type.

  Deliberately not moved, because a peer outside this workspace pins them:

  - auth/step-up/approve-request stays at 0.2 on the VTA: the fielded approvers
    (vta-mobile-agent-ios, which routes by a hard-coded 0.1/0.2 type list, and the
    browser plugin) accept only 0.1 and 0.2.
  - the VTC still serves auth/step-up/approve-response/0.4 beside 0.6, for the
    console's unsigned session-passkey answer, which 0.5 onward forbids.

- **vta**: Serve only the current keys/list, consent/list, persona and did-management versions ([#2318](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2318))

The VTA and its clients move off these superseded versions, and the VTA stops
  serving the old ones:

  - keys/list 0.1 -> 0.2: paging moves from `offset`/`total` to `cursor` +
    `limit` -> `nextCursor`. The VTA pages by key id under a cursor bound to the
    filters it was minted for, and refuses one it did not issue. The did-secrets
    bundle export, `fetch_context_secrets` and pnm's mediator console follow the
    cursor; `pnm`/`cnm keys list` take `--cursor` in place of `--offset` and print
    the next one.
  - consent/list 1.0 -> 1.1 (`since` -> `syncToken`, `cursor` ->
    `nextSyncToken`; the VTA offers neither yet, so only the version moves).
  - persona/correlation/analyze 1.0 (retired) and 1.1 -> 1.2 (a finding's `why`
    -> `reason`), persona/profile/timeline 1.0 -> 1.1 (an event's `at` ->
    `occurredAt`; an event stored as `at` still reads). The retired
    persona/facet/{put,list,delete}/1.0 aliases are no longer routed: use
    persona/world/*.
  - The VTA's outbound did-management vocabulary: did/list 0.1 -> 0.2, which the
    hosting service already serves (`cursor`/`nextCursor` in place of
    `offset`/`total`; the reconcile reads until no cursor is offered),
    server/register and registry/admin-register 0.1 -> 0.2, and the retired
    did/{publish,enable,disable} and domain/disable replaced by did/set-state and
    domain/set-state.

- **external**: Serve and send only the current external/* versions ([#2311](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2311))

trust-tasks-rs 0.35 deprecates every superseded Trust Task version and withdraws each about 90 days later. Every current `external/*` version is already in 0.35, so the VTA serves it now and stops serving the old one, and every client in the workspace sends it.

  Served now (the old versions are refused `unsupportedVersion`/`unsupportedType`):

  - `external/accounts/{list,get,create,update,bindings/grant,bindings/revoke,probe,keys/rotate,suspend,resume,archive,restore}` 0.2 (from 0.1). `secret/set`, `setup` and `delete` stay at 0.1, their current version.
  - `external/credentials/issue` 0.3 only (0.1 and 0.2 are no longer served).

  On the wire:

  - An account's `lastProbe` (`AccountProbeReport`, `external/_shared/0.2`) names when the probe ran `probedAt`, not `at`. A report stored by an earlier VTA is answered under the new name; nothing is rewritten.
  - Issuance is 0.3's: a `scope` for every brokered model but `s3-static-presign`, which takes a `presign` batch of at most 64 operations (a 65th is `malformedRequest`); a batch whose sealed answer would not fit is `responseTooLarge` and costs none of the binding's rate. 0.1's single, unbound presigned request is gone with it.

  Clients move with it:

  - `vta-sdk`: `TASK_EXTERNAL_ACCOUNTS_*_0_1` become `_0_2`; `TASK_EXTERNAL_CREDENTIALS_ISSUE_0_1`/`_0_2` are removed. `VtaClient::external_credentials_issue` sends 0.3 (it took the 0.1 payload); `external_credentials_issue_v2`/`_v3` are removed, and `external_credentials_issue_presign` no longer falls back to 0.2.
  - `vta-external`: `batch::PresignBatch`/`PresignRequest` are 0.3's types and `MAX_OPERATIONS` is 64; `MAX_OPERATIONS_0_3` is removed.
  - `pnm external issue` drops `--object-key` (0.3's `scope` takes none; an `s3-static-presign` account is asked with `--presign`).
  - The VTC (`auth: vta-account` storage) asks its VTA only at 0.3: the account check is a one-`get` batch on the canary, reads and deletes are batches of one, and a write the VTC makes itself is presigned as a `put` bound to its length and SHA-256 (`PresignedBlobs::put` hashes the staged file whenever its presigner `presigns_ops`). It no longer falls back to 0.2 for a VTA without 0.3.

- **git-ns**: Serve and send only the current git-ns/* versions ([#2314](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2314))

trust-tasks-rs 0.35 deprecates every superseded Trust Task version and
  withdraws each about 90 days later. Every current git-ns version is already
  in 0.35, so the VTC moves to it and stops serving the old ones (refused
  `unsupportedVersion`).

  Served now, at the current version only:
  - git-ns/namespace/bind 0.2 (from 0.1), namespace/reseat 0.4 (from 0.3)
  - git-ns/repo/adopt 0.3, repo/archive 0.3, repo/transfer 0.3 (from 0.1),
    repo/create 0.4 (from 0.3)
  - git-ns/right/grant 0.4 and right/revoke 0.4 (from 0.3),
    right/break-glass 0.2 and right/ratify 0.2 (from 0.1)
  - git-ns/drift/resolve 0.4 (from 0.1 revert-only and 0.3)
  - git-ns/roles/reproject 0.2 (from 0.1)
  - git-ns/view 0.6 (from 0.1, 0.2, 0.4 and 0.5): one handler for the member's
    view and `scope: administrator`
  - the administrator's reads: namespace/list 0.2, repo/list 0.2,
    right/list 0.3, right/issued-by-departed 0.3, bridge/job/list 0.4 (from
    0.1 and 0.2), projection/show 0.3, account/list 0.2, activity/list 0.3
  - git-ns/right/break-glass-notice is sent at 0.2 (from 0.1)

  On the wire: a record's `breakGlass.at` is `recordedAt`
  (git-ns/_shared/0.6), a break-glass notice's `at` is `occurredAt`, an
  activity item's `at` is `occurredAt`, and a repository's `lastCheck.at` is
  `concludedAt`. Ratifying names `breakGlassAt` as before, read from
  `breakGlass.recordedAt`.

  Nested repository paths (git-ns/_shared/0.6): a repository resource is
  `<forge-host>/<owner>/<repo-path>` with 1 to 21 path segments of up to 255
  characters, so `gitlab.com/acme/platform/tools/cli` is one repository of the
  namespace `gitlab.com/acme`. A repository contains only itself: a right on
  `gitlab.com/acme/platform` is no right on `gitlab.com/acme/platform/tools/cli`.

  The bridge's own tasks keep their older versions beside the current ones,
  because the released bridge (OpenVTC/verifiable-git-infrastructure
  `vgi-bridge` v0.25.0) still speaks only them: it sends `git-ns/bridge/event`
  0.3 by default (0.1, 0.2 or 0.4 as configured) and `git-ns/bridge/result`
  0.1, and takes `git-ns/bridge/job` 0.4 and 0.5. So the VTC now accepts
  bridge/event 0.1 to 0.5 and bridge/result 0.1 and 0.2, and sends each job
  as the newest bridge/job version the bridge lists in `trust-task-discovery`
  — 0.6, else 0.5, else 0.4 — and a job naming a repository only 0.6 can
  carry to no bridge without 0.6 (bridge/job 0.6, *Changes from 0.5*). Those
  older bridge versions go once a bridge release speaking the current ones is
  deployed.

  One divergence kept, not introduced here: git-ns/drift/resolve 0.3 and 0.4
  read an unreported role map as the default one; this VTC still refuses an
  adopt with `git-ns:roleMapUnknown` until the bridge reports its map,
  failing closed.

  Clients move with it: the admin console (Repos plugin, member portal,
  openapi.json and wire.ts regenerated, list-limits.json), `cnm git`, and
  vtc-client, whose `git_ns_view` now takes `administrator` and `break_glass`
  and replaces `git_ns_view_v2`, `git_ns_view_v4` and `git_ns_view_v5`;
  `git_ns_drift_resolve` (0.4) replaces `git_ns_drift_resolve_v3` and the
  deprecated 0.1 form, and `GIT_NS_DRIFT_RESOLVE_TYPE` replaces
  `GIT_NS_DRIFT_RESOLVE_V3_TYPE`. vta_sdk::openapi's `GitNsView01*` wrappers
  are `GitNsView06*`.

- **rooms**: Serve and send only the current rooms tasks, keeping what pnm-browser-plugin sends ([#2315](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2315))

The rest of the `rooms` family, and `vtc/rooms/offers/list`, move off their superseded versions (part of the migration off the versions trust-tasks-rs 0.35 deprecates, trust-tasks-tf #921). Every sender in this workspace goes at the current version with no fallback. The versions `pnm-browser-plugin` still sends stay served (below).

  ## Old → current

  | Task | Was served | Now served | What changed on the wire |
  |---|---|---|---|
  | `rooms/keys/act` (VTA) | 0.1–0.6 | **0.8**, and 0.1 and 0.5 (kept) | 0.8's request and response schemas are 0.6's. Its closed table adds, from 0.7, `vtc/rooms/offers/list/0.4`, `rooms/records/put/0.3`, `rooms/records/list/0.3`–`0.5`, `rooms/info/0.2`–`0.3` and `rooms/epoch/chain/0.2`, and from 0.8 `rooms/records/prune/0.1`/`0.2` and `rooms/records/retention/set/0.1` as `admin`, with a presentation. 0.1 and 0.5 keep their own tables and refuse those `typeNotActable`. |
  | `rooms/keys/browse` (VTA) | 0.1, 0.2 | **0.3**, and 0.1 (kept) | `lastPrune` passed through from `rooms/records/list/0.5`, its instant named `prunedAt`. |
  | `rooms/owner/register` (VTA) | 0.1, 0.2 | **0.2** | Unchanged. The 0.1 refusal of a failed list delivery is gone. |
  | `rooms/info` (hosts) | 0.1, 0.2 | **0.3**, and 0.1 (kept) | `lastPrune.at` → `prunedAt` (`rooms/_shared/0.2`). |
  | `rooms/records/list` (hosts) | 0.1–0.3 | **0.5**, and 0.1 (kept) | `cursor` → `nextCursor` (0.4); `lastPrune.at` → `prunedAt` (0.5). |
  | `rooms/records/prune` (hosts) | 0.1 | **0.2** | `prune.at` → `prunedAt`. |
  | `vtc/rooms/offers/list` (VTC) | 0.1–0.3 | **0.4**, and 0.2 (kept) | `renewals[].renews` → `renewsAt`. |

  Hosts are `vtc-service` and `room-host` (through `vti-rooms`); the act and browse key holder is `vta-service`.

  Senders moved:
  - **vta-sdk:** `room_act` and `room_act_community` send `rooms/keys/act/0.8` only and return its types; `room_owner_register` sends 0.2 only. `is_offer_type` / `is_community_type` include `vtc/rooms/offers/list/0.4`. `TASK_ROOMS_KEYS_ACT_0_{2,3,4,6}`, `TASK_ROOMS_KEYS_BROWSE_0_2` and `TASK_ROOMS_OWNER_REGISTER_0_1` are removed; `TASK_ROOMS_KEYS_ACT_0_8` and `TASK_ROOMS_KEYS_BROWSE_0_3` are added.
  - **vtc-client:** `room_info` sends `rooms/info/0.3` (`room_info_v2` and `RoomInfoV2Response` are gone); `prune_records` sends `rooms/records/prune/0.2`; `list_records` sends `rooms/records/list/0.5`.
  - **pnm (vta-cli-common):** `rooms list`, `put` and the tier read go through act 0.8 at `records/list/0.5`, `records/put/0.3` and `info/0.3`; `rooms offers list|renew|accept` list at `vtc/rooms/offers/list/0.4` only.
  - **vti-rooms:** `RecordPrune::to_wire` writes `prunedAt`; `ROOMS_INFO_V3_TYPE`, `ROOMS_RECORDS_LIST_V5_TYPE`, `ROOMS_RECORDS_PRUNE_V2_TYPE` replace `ROOMS_INFO_V2_TYPE`, `ROOMS_RECORDS_LIST_V3_TYPE`, `ROOMS_RECORDS_PRUNE_TYPE`; `ROOMS_RECORDS_LIST_V2_TYPE`, `record_tasks::list_v3_response` and `blob_tasks::list_v2_response` are gone.

  `retry_safety`, `budget`, `ALL_URIS`, the policy gate's subject rule, both services' conformance tables and error-code censuses are updated. Docs are updated, except design-note version histories.

  ## Kept for a deployed peer

  `pnm-browser-plugin` (`@openvtc/pnm-core`, outside this workspace) sends these today, so they stay served until it moves:
  - `rooms/keys/act/0.1` and `rooms/keys/act/0.5`
  - act-wrapped `rooms/info/0.1`, `rooms/records/list/0.1`, `rooms/records/put/0.1` and `0.2`, `rooms/epoch/chain/0.1`
  - `rooms/keys/browse/0.1`
  - `vtc/rooms/offers/list/0.2`

  `rooms/owner/register/0.2`, which it also sends, is current.

  Also kept: `rooms/owner/group/remove/0.1`, the only task that removes a member of a `private` room from its group (the specification problem recorded in #2295).

  ## Breaking changes

  - **API:** the public `vta-sdk`, `vtc-client` and `vti-rooms` surfaces above change.
  - **Wire:** a client sending a dropped version gets `unsupportedType` / `unsupportedVersion`. The SDK and `pnm` no longer fall back: an agent or community that does not serve the current version is reported for upgrade.

  ## Not done here

  - `pnm rooms put` still refuses provenance on an `open` room. Act 0.8 now completes `rooms/records/put/0.3`, which `pnm` sends, but it does not yet write the provenance members into the cleartext.
  - `pnm-browser-plugin` needs a follow-up there to move to act 0.8, and the versions above can then go.

- **vtc**: Serve only the current action list, live channel, storage, website, relationship-lifecycle and step-up notice versions ([#2310](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2310))

trust-tasks-rs 0.35 deprecates every superseded Trust Task version and
  withdraws each about 90 days later. The VTC moves to the current version of
  each task below and stops serving the old ones, which are now refused
  `unsupportedVersion`. Every current version is already in trust-tasks-rs
  0.35.3.

  | Task | Was served | Now |
  |---|---|---|
  | vtc/admin/actions/{list,show,cancel,acknowledge} | 0.1, 0.2 | 0.3 |
  | vtc/admin/events/subscribe (stream of event) | 0.1–0.4 (event 0.1–0.4) | 0.6 (event 0.5) |
  | vtc/operator/offline-write (record type) | 0.1 | 0.2 |
  | vtc/storage/configs/{create,update} | 0.1, 0.2 | 0.3 |
  | vtc/storage/configs/retire | 0.1 | 0.3 |
  | vtc/storage/credentials/set | 0.2 | 0.3 |
  | vtc/rooms/storage/assign | 0.1 | 0.2 |
  | vtc/rooms/storage/migrate | 0.1, 0.2 | 0.3 |
  | vtc/website/files/list | 0.1 | 0.3 |
  | vtc/relationships/{suspend,restore} | 0.1 | 0.2 |
  | vtc/members/step-up-passkey-notice (sent) | 0.1 | 0.2 |

  On the wire:
  - An action's approvals name their instant `decidedAt` (was `at`,
    actions/_shared/0.3). A cooling-off is always category `coolingOff` with
    `landsAt` and `cancellableBy`; 0.1's `ext.coolingOff` rendering is gone.
  - An operator's offline write is raised under `offline-write/0.2`, its record
    naming the instant `writtenAt`. Items raised before this build are stored
    under 0.1 and shown as 0.2 (`at` read as `writtenAt`), so no stored action
    needs a migration.
  - The live channel's request names its resume token `resumeToken` (was
    `since`), and its hints name their instant `observedAt` (was `at`). The
    topic set is 0.4's; there is no per-version topic set any more.
  - Every parked storage operation's next step expects
    `vtc/admin/actions/show/0.3`.
  - storage/configs/retire 0.3 item 3: a config is refused `migrationsInbound`
    (with `details.migrations`) while a migration of room files onto it is
    queued, running or paused — including one that kept its target after the
    room was reassigned. The check is made again when a parked retirement
    executes, under the storage lock, and a fresh migration's target is
    re-checked under the same lock, so no migration onto a config starts between
    the check and the config leaving `active`. 0.1 had no such refusal.
  - website/files/list 0.3: an item's `modifiedAt` is `updatedAt`, and
    `nextCursor` is absent on the last page, never `null`.
  - relationships suspend/restore 0.2: a superseded or withdrawn edge's
    `state.at` is `endedAt` (vtc/_shared/0.4/relationship-lifecycle).
  - step-up-passkey-notice 0.2: the notice names its instant `occurredAt`.

  Action summaries: templates are added for the current storage task versions
  (pinned in the build and in the console). The templates for the versions no
  longer served stay, so an action recorded under one still renders in the
  history. A parked storage operation recorded under a version no longer served
  cannot execute after an upgrade; it fails its recheck and must be asked again.

  Clients move with it: the admin console (live channel at 0.6 with no
  discovery-based version choice, the action list and storage at the current
  versions; openapi.json and wire.ts regenerated), vtc-client (`list_actions`,
  `show_action`, `cancel_action` at 0.3) and `cnm actions watch` (subscribe
  0.6, event 0.5), `cnm storage` (credentials/set 0.3).

- **vta**: Serve only the current vault/* and device/* versions ([#2309](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2309))

The VTA, its SDK, CLI and MCP bridge move off the superseded vault and device
  Trust Task versions, and the VTA stops serving the old ones:

  - vault/list 0.1/0.2/0.3 -> 0.4: request `pageSize` -> `limit`, response
    `truncated`/`cursor` -> `nextCursor`. The VTA now pages for real (keyset on
    entry id, the cursor bound to the filters it was minted for) and answers a
    foreign cursor `vault/list:cursorInvalid`, since 0.4 requires a `nextCursor`
    whenever more entries match.
  - vault/get 0.1/0.2 -> 0.3, vault/upsert 0.1/0.2/0.3 -> 0.4 (`created` ->
    `wasCreated`), vault/release, proxy-login and sign-trust-task 0.1 -> 0.2.
  - vault/credentials/get 0.1 (retired) -> 0.2, which carries the body as stored
    in the member its format calls for: `credential` for a Data Integrity
    credential, `credentialBase64` for an SD-JWT or an mdoc (dtgwg-trust-tasks-tf
    #919). 0.1 could only answer with a JSON object, so every SD-JWT VC in the
    vault failed to fetch.
  - device/register, wipe, set-wake 0.1 -> 0.2, device/list 0.1/0.2 -> 0.3
    (`limit`/`nextCursor`, keyset paging), device/heartbeat 0.1/0.2 -> 0.3
    (`serverTime` -> `respondedAt`). The device handlers parse the generated
    payloads and emit camelCase enum values themselves.

  The `wire_v0_2` edge transform no longer retypes a request to a 0.1 URI and
  dispatches it through a 0.1 handler: the dispatch table registers the served
  version, and the transform only rewrites the vault enum values between the
  wire's camelCase and the storage types' kebab-case. The JWE-sealing handlers
  always seal camelCase cleartext, so the task-local wire version is gone. The
  vault and device rows leave `deprecation::SUPERSEDED_TASKS`.

  `vault/_shared/0.3`'s `VaultEntry` no longer declares the archival-lifecycle
  members `vault/_shared/0.1` carried (`status`, `archivedAt`, `deletedAt`,
  `graceUntil`) and is `additionalProperties: false`, so an archived or deleted
  entry now carries them in `ext["org.openvtc.vault-lifecycle"]` (SPEC §4.5.1);
  an active entry carries none, as before. Restoring them to the shared
  component is a registry change.

- **vtc**: Serve only the current vtc/rooms, storage, groups, directory, registry and relationships tasks ([#2308](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2308))

trust-tasks-rs 0.35 deprecates every superseded Trust Task version and
  withdraws each about 90 days later. Every current version below is already
  in 0.34, so the VTC moves to it now and stops serving the old one.

  Served now (old versions refused `unsupportedVersion`):
  - vtc/directory/entries/list 0.2, vtc/directory/export 0.2,
    vtc/directory/notes/list 0.2 (from 0.1)
  - vtc/groups/list, vtc/groups/members/list, vtc/groups/requests/list 0.2
    (from 0.1)
  - vtc/registry/records/list 0.2, vtc/registry/sync-jobs/list 0.2,
    vtc/registry/sync-jobs/retry 0.2 (from 0.1)
  - vtc/relationships/list 0.3 (from 0.2), vtc/relationships/revoke 0.2
    (from 0.1)
  - vtc/rooms/community/create 0.4 (from 0.1-0.3), get 0.3 and list 0.3
    (from 0.1-0.2), update 0.3 (from 0.1-0.2), members/remove 0.2 (from 0.1)
  - vtc/rooms/get 0.3 (from 0.1-0.2), vtc/rooms/list 0.2 (from 0.1)
  - vtc/storage/configs/get and list 0.2 (from 0.1)

  On the wire: a paged response's `nextCursor` is absent on the last page,
  never null; a hosted room's `createdAt`, `updatedAt` and `epochExpiresAt`
  are RFC 3339 strings (vtc/_shared/0.3/room-storage); sync-jobs/retry
  reports an in-flight job `inFlight` (was `notFailed`). A community room is
  always created with its profile written into it, and a removal always
  withdraws the member at an open or attributed room's host.

  Clients move with it: the admin console (openapi.json and wire.ts
  regenerated), vtc-client, and `cnm rooms`, which no longer falls back to
  older versions and tells the operator to upgrade a VTC that does not
  serve the current one. vta_sdk::openapi drops the superseded wrappers.



### Build & CI

- **deps**: Compile only the trust-tasks-rs spec families each crate uses ([#2326](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2326))

The workspace `trust-tasks-rs` entry enabled `all-specs`, so every crate that
  depends on it, and every consumer of a published VTI crate, compiled all 34
  generated spec families (~70 MB of Rust, 14 GB peak rustc RSS). The workspace
  entry now enables `validate` only, and each crate lists the families it names:
  a `trust_tasks_rs::specs::<family>` path, or a Type URI it sends, serves or
  looks up in `schema_index`.

  The workspace union is 29 families. The five dropped (chat, process-attestation,
  sync, vrc, webvh) appear nowhere in VTI: no path, no Type URI, no handler. A
  received document of one of those types was already refused as unsupported;
  it is now dispatched to that refusal without a schema check first.

  What shrinks: `vti-rooms-wasm` compiles `rooms` alone (trust-tasks-rs dev
  build 14.2 GB / 174 s -> 1.5 GB / 7 s). Everything that depends on vta-sdk
  still needs 23-29 families, so the workspace, service and mobile builds are
  roughly unchanged (mobile `check` 12.9 -> 11.1 GB); the swap safety nets stay.



### Chore

- **deps**: Trust-tasks-rs 0.36, affinidi-tdk 0.36, affinidi-messaging-sdk 0.44, mediator 0.48 ([#2319](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2319))

One trust-tasks-rs in the graph again, at 0.36.1 — the first release
  carrying vta/contexts/delete/1.1 (trust-tasks-tf #967). TDK moved in
  lockstep (affinidi-tdk-rs #978: affinidi-tdk 0.36, affinidi-messaging-sdk
  0.44) and so did the mediator (affinidi-messaging-mediator #46, released as
  0.48.0: test-mediator, mediator-admin, mediator-tui).

  trust-tasks-rs 0.36 emits trust-task-error/0.6, which adds the
  unsupportedExtension and indeterminate standard codes (framework 0.7,
  SPEC §8.3). Both services' framework_error_type_uri() move to 0.6 so an
  unrouted refusal speaks the same version as a routed one — the drift
  unrouted_and_routed_errors_agree_on_the_type_uri exists to catch — and the
  fixtures standing in for this workspace's own refusals follow, keeping
  one error version in vtc-service's binding census. Fixtures for foreign
  peers (a DID host) keep 0.5: a consumer still accepts it (SPEC §5.2).
  vta-sdk and the admin console recognise any trust-task-error/ version.

  0.36 also marks every prebuilt spec module deprecated in favour of
  trust-tasks-build. The workspace already allows `deprecated`;
  vta-external, vti-vetting-pcs and vta-persona did not inherit the
  workspace lints, and now do.

- **deps**: Affinidi-messaging-sdk 0.43, affinidi-tdk 0.35, mediator 0.47 (messaging/* 0.2) ([#2304](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2304))

affinidi-messaging-sdk 0.43 (affinidi-tdk-rs #977) speaks ping,
  account/{get,list,add,update}, audit/list and message/status at 0.2,
  falling back to 0.1 for a mediator before 0.47. affinidi-tdk 0.35 goes
  with it, and the mediator crates move to 0.47, the first release that
  serves 0.2 (affinidi-messaging-mediator #40, #42).

  From 0.42 the SDK generates its own messaging/* types at build time and
  takes and returns those (`affinidi_tdk::messaging::tasks`), not
  `trust_tasks_rs::specs::messaging`. Two call sites move:

  - vta-sdk's acl_setup builds the client's allow-all ACL as the SDK's
    account/update 0.2 `MediatorAcl`.
  - pnm-cli takes `AccountType` from mediator-admin's 0.2 re-export.

  The SDK's generator (trust-tasks-build, typify, schemars 0.8) joins the
  graph as a build dependency. Still one trust-tasks-rs and one SDK.



## [0.74.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.73.0...vta-sdk-v0.74.0) — 2026-10-27


### Added

- **vtc**: Serve the current vtc/auth, list, manifest and resend versions only ([#2298](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2298))

The VTC stops serving superseded Trust Task versions in the vtc/auth,
  join-requests, members, endorsements, endorsement-types and vetting
  families, and every in-repo sender (admin console, member portal,
  vtc-client, cnm-cli) moves to the current version:

  - vtc/auth/admin-session 0.1 -> 0.2: `expiresAt` is an RFC 3339
    date-time, not Unix seconds.
  - vtc/auth/recognise/challenge 0.1 -> 0.2: `expiresAt` RFC 3339.
  - vtc/auth/recognise 0.2 -> 0.3: `data.accessExpiresAt` RFC 3339.
  - vtc/{members,join-requests,endorsements,endorsement-types}/list
    0.1 -> 0.2: `nextCursor` is absent on the last page, never `null`.
    Fixed at the cause: `vti_common::pagination::Paginated` now omits a
    `None` cursor (no list schema requires the member, so 0.1 lists
    still conform).
  - vtc/join-requests/manifest: 0.3 no longer served (0.4 only); the
    0.2/0.3 generated vocabulary types (VettingRequirements,
    CommunityBranding, RequestedAttribute, Criterion) are replaced by
    0.4's throughout, including vta_sdk::openapi wrappers
    (JoinManifest04*), vtc-client and cnm-cli.
  - vtc/vetting/vetters/resend 0.1 no longer served (0.2 only);
    VETTING_VETTER_RESEND_TYPE now names 0.2 and the *_0_2_* constants
    are removed. A non-administrator naming `memberDid` is refused
    permissionDenied (0.2 Conformance item 2).

  vtc/install/claim/{start,finish} 0.2 is deliberately left served: 0.3
  is a different ceremony (claim under a DID the founder already holds,
  with a step-up approver), and its own specification says "a passkey
  install keeps using 0.2". Retiring 0.2 would remove passkey install.

  admin-ui openapi.json and wire.ts regenerated.

- **rooms**: Room hosts serve only the current create, records/get, epoch/prune and blobs versions ([#2297](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2297))

Room hosts (vtc-service, room-host) stop serving rooms/create/0.1,
  rooms/records/get/0.1, rooms/epoch/prune/0.1, rooms/blobs/get/0.1 and
  rooms/blobs/upload/{begin,chunk,commit,abort}/0.1, and every sender in the
  workspace moves to the current version (trust-tasks-tf#921).

  A proxied upload's chunk, commit and abort are now always signed by the
  single-use uploadKey the begin names, never by the member
  (rooms/blobs/upload/begin/0.2 items 3, 14-15).

  rooms/records/put 0.1/0.2 and rooms/epoch/chain 0.1 stay served: rooms/keys/act
  0.6, the newest act VTI serves, completes no later version of either, so
  removing them would break every member write and chain read made through a
  VTA. Direct senders move to put 0.3 and chain 0.2 now.

- **persona**: Serve only the current attribute/profile/world/contact task versions ([#2296](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2296))

* feat(persona)!: serve only the current persona attribute/profile/world/contact versions

  attribute/put, attribute/promote, profile/put, profile/compose,
  local/profile/put, world/put and contact/lists/put move 1.0 -> 1.1;
  contact/put 1.0 and 1.1 -> 1.2; contact/get and contact/list 1.0 -> 1.1.
  The old versions are no longer served. On the wire the create-or-replace
  responses rename created -> wasCreated; contact get/list answer the
  holder's annotations.

- **rooms**: Serve and send only the current rooms/keys and rooms/owner/group versions ([#2295](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2295))

The VTA stops serving the superseded member-key-holder and owner-group versions,
  and every sender (vta-sdk, vta-cli-common/pnm, the VTC as a community's owner)
  sends the current one with no fallback:

  - rooms/keys/open 0.1 -> 0.2, file-key 0.1 -> 0.2, seal 0.1 -> 0.2,
    key-package 0.1 -> 0.2, list 0.1 -> 0.2, chain 0.1 -> 0.2,
    backfill 0.1 -> 0.2 (fetching with rooms/epoch/chain/0.2 only)
  - rooms/owner/group/add 0.1, 0.2 -> 0.3; remove 0.2 -> 0.3; renew 0.1 -> 0.2

  rooms/owner/group/remove/0.1 is kept, served and sent: 0.3 refuses a private
  room (privateRoom) and names 0.1 as that tier's removal, so withdrawing 0.1
  would leave no way to remove a member of a private room.



### Chore

- **deps**: Trust-tasks-rs 0.35 (affinidi-messaging-sdk 0.41, affinidi-tdk 0.33, mediator 0.46) ([#2300](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2300))

* chore(deps)!: trust-tasks-rs 0.35 (affinidi-messaging-sdk 0.41, affinidi-tdk 0.33, mediator 0.46)

  trust-tasks-rs, -proof, -https, -didcomm, -tsp and -capability-client
  0.34 -> 0.35 (0.35.3), in lockstep with affinidi-messaging-sdk 0.41,
  affinidi-tdk 0.33 (affinidi-tdk-rs #975) and the mediator crates 0.46,
  which are built on them. One trust-tasks-rs in the graph.

  0.35 brings the lowerCamelCase registry/* versions with record validity
  windows (trust-tasks-tf #925), which the VTC's registry client needs
  ([#2287](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2287)), and marks every superseded spec version deprecated
  (trust-tasks-tf #921). VTI still names many superseded versions while it
  moves to the current ones, so `deprecated` is allowed for the workspace
  (and in room-host, vti-rooms, vti-voting and vti-witness, which do not
  inherit its lints), with a note to remove it when that move is done and
  before those versions are withdrawn.

  0.35's Type URI parser accepts any scheme but `http`, case-insensitively,
  for third-party registries (trust-tasks-tf #922, #934), and keeps the
  authority as written. `HTTPS://trusttasks.org/...` now parses, as a
  lookalike authority rather than an unparseable string; the proof-purpose
  classifier still gives it Authentication, never the attestation purpose.
  The classifier test moves it to the lookalike list.



## [0.73.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.72.0...vta-sdk-v0.73.0) — 2026-10-26


### Added

- **vta-vault**: Narrow a vault query to one subject with subjectDid (vault/credentials/query/0.1) ([#2284](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2284))

vault/credentials/query/0.1 gained a `subjectDid` request member
  (dtgwg-trust-tasks-tf #884, in trust-tasks-rs 0.34): it narrows the other
  constraints to credentials whose subject — the DID a presentation of the
  credential is made as — is that DID. The VTA now honours it, matching the
  stored `subject_did` (Data Integrity `credentialSubject.id`, SD-JWT `sub`).

  It narrows only. On its own it is no filter, so a query naming nothing
  but `subjectDid` is still refused as an enumeration.

  This lets a wallet offer a VTC member-directory verification only the
  credentials bound to the member's DID, which is the only holder the
  VTC accepts.

- **vtc**: Seal a storage credential in the console (vtc/storage/credentials/set/0.2) ([#2280](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2280))

The console now sets a `sealed` config's credential itself. The administrator
  enters an S3 key pair, a Google service-account key file or a Sui key, and the
  browser seals it to the community before anything is sent, as
  `vtc/storage/credentials/set/0.2` requires of a producer: HPKE base mode
  (X25519-HKDF-SHA256, HKDF-SHA256, ChaCha20-Poly1305, info
  `vta-sealed-transfer/v1`) to the X25519 form of the community DID's `#key-0`,
  read from the DID log the VTC serves at `/.well-known/did.jsonl`. Only the
  armored block, its digest and the reason are sent; the change parks for
  approval like every storage change, and approvers see the digest.

  - `admin-ui/src/lib/sealed-transfer.ts` ports the sealing side of
    `vta_sdk::sealed_transfer`: CBOR chunk framing, the AAD, 32 KiB chunking,
    ASCII armor with CRC-24, and the multibase sha2-256 digest. Built on
    `@hpke/core`, `@hpke/chacha20poly1305`, `@hpke/dhkem-x25519`,
    `@noble/curves` and `cborg`.
  - Shared vectors (`sealed-transfer.vectors.json`) hold the two sides together.
    The console test reproduces them byte for byte, and the `storage_credentials`
    tests open them with the community's own opener, including a two-chunk block
    and a refused replay into another config.
  - The cleartext is sealed before any mutation sees it and cleared from the
    form once sealed. Where the browser cannot seal (no DID log served here, or
    no console key), the page says so and shows `cnm storage credentials set`,
    which stays the terminal route.
  - `vta_sdk::openapi` gains wrappers for the payload, response and
    `SealedCredentialCleartext`, so the console's types are the specification's.

- **vta**: Did:scid:vh:1 identities, create/1.2, and VTA/VTC presentation config ([#2257](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2257))

* feat(vta-sdk): did:scid:vh:1 identity rules and did:scid secret kids (VTI-KEY-160 to VTI-KEY-164)

- **vta**: Operation budgets for Trust Task work (VTI-TRN-029) ([#2264](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2264))

* feat(vta)!: operation budgets for Trust Task work (VTI-TRN-029)

  A VTA offered more Trust Task work than it can serve stops answering in
  time; on a TEE appliance health checks then fail and the watchdog restarts
  the enclave. Three budgets now bound that work, each unset by default:

  - operation_rate_limit_per_sec (+ _burst): the whole appliance, shared by
    REST, DIDComm and TSP.
  - operation_rate_limit_per_subject_per_sec: each client with standing, by
    its DID, charged before the appliance budget.
  - operation_rate_limit_unauthenticated_per_sec: DIDComm / TSP senders
    without an ACL entry (login steps, public tasks, counterparties,
    approvers, refusals), apart from the clients' budget. Past it there is no
    reply, so a flood cannot cost a signature per message.

  A task is charged its weight in signs (vault release 2, DID create and
  delete 10, others 1), after authentication and before it runs. REST
  answers 429 with x-rate-limit-source: vta and scope operations or
  operations-subject; DIDComm and TSP a signed, retryable unavailable with
  retryAfter. A refused document is not recorded (VTI-OPS-026), so a resend
  is a retry.

  The keys are config and tenant-overlay only, never config/patch, so a TEE
  enclave restart keeps them. A zero is refused at load. pnm and cnm explain
  operations and operations-subject refusals.

- **rooms**: Record provenance, record retention and prune, and the epoch floor ([#2272](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2272))

* feat(rooms)!: a record says what kind of claim it is and when it lapses — rooms/records/put 0.3 and provenance in the sealed body

- **vtc**: Rooms/storage/migrate 0.2 and rooms/get 0.2 — fixed target, one retry owner, resume without consent, orphans, pause reporting, queueing ([#2273](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2273))

Serves vtc/rooms/storage/migrate/0.2 and vtc/rooms/get/0.2 (trust-tasks-tf
  engine and behave the 0.2 way. The migration is reported through
  vtc/_shared/0.1/room-migration.

- **vtc**: Ambient and sealed storage auth, GCS, and vtc/storage/* 0.2 ([#2271](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2271))

Implements trustoverip/dtgwg-trust-tasks-tf#866 on the VTC.

  - Serves vtc/storage/configs/{list,get,create,update}/0.2 beside 0.1, each
    version answered at its own (a 0.1 reader is shown a config without its
    `roleArn`, and `notAllowed` as `required`), and
    vtc/storage/credentials/set/0.2.
  - `ambient` and `sealed` authentication for `s3` and `gcs`, gated by the host
    operator (`[rooms.files.auth]`, absent = off; create/0.2 item 9). A refusal
    is `authNotAllowed` with `details.reason` (doesNotFitKind,
    roleArnNotApplicable, disabledByHost); a config whose mode the host
    withdrew reports `notAllowed` and can be moved off it (update/0.2 item 8).
  - Room-scoped credentials (create/0.2, "Room-scoped credentials"): one per
    (config, room or probe scope, read/write/delete), never the bucket, at most
    15 minutes, memory only, never used unscoped. S3 ambient: STS AssumeRole of
    `roleArn` (else the host's role, else the identity's own) with a session
    policy written by a JSON encoder, optional `aws:SourceIp`; sealed AWS keys:
    GetFederationToken; R2/B2/MinIO keys presign single objects. Requests are
    SigV4-presigned here (aws-sigv4) and go through the existing PresignedBlobs.
    GCS (new backend, object_store): ADC or an operator-named service account
    impersonated for 900 s, or a sealed service-account key minted at Google's
    own token endpoint, exchanged at Google STS under a Credential Access
    Boundary whose condition a CEL builder quotes.
  - Sealed credentials (credentials/set/0.2): opened with the community's key
    (new additive `SealedPayloadV1::StorageCredential` in vta-sdk), checked as
    received against `SealedStorageCredential`, kind and configId, stored
    encrypted in a new `storage_credentials` keyspace excluded from backup and
    cleared on import, reported by an HMAC fingerprint, never returned, logged
    or audited, destroyed when replaced or when `auth` leaves `sealed`; the
    parked action drops the sealed block when it closes.
  - Console: storage forms speak 0.2 (S3/GCS, VTA account/ambient/sealed,
    roleArn, moving auth), sealed configs labelled as no protection against the
    machine's operator. `cnm storage {list,get,credentials set}` seals the
    credential to the community's DID.
  - Docs: docs/03-vtc/room-storage.md, data-rooms-files.md §7.4.

- **vta**: Vault/credentials/present — present a held credential to a verifier the client names ([#2265](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2265))

Serves vault/credentials/present/0.1 (trust-tasks-tf #871): the VTA
  presents a credential from its principal's vault to the audience the
  client names, bound to the client's nonce, as the persona the
  credential is held by. A Data Integrity credential is wrapped in a VP
  signed by the holder; an SD-JWT-VC is presented with a kb-jwt naming
  the audience and nonce, disclosing only the requested claims. A request
  that would disclose more than it names is refused wouldOverDisclose
  unless the client allows it.

  Gated on the new credentialPresent capability, classified in
  retry_safety, audited at the dispatch spine, and guarded in vta-mcp
  like the other vault writes. Bumps trust-tasks-rs to 0.33.2, whose
  record_expiry now includes the skew allowance; the retention test
  expects that bound.

- **vtc**: Move a room's files to another storage config (rooms/storage/migrate) ([#2261](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2261))

Serves vtc/rooms/storage/migrate/0.1 (data-rooms-files.md §7.3, phase P10):
  a holder of vtc.rooms.admin moves a hosted room's existing blobs onto the
  storage config it is assigned to. Each blob is copied, read back from the
  target and checked against every chunk digest and the whole-blob digest of its
  committed manifest, and only then switched; the old copy is deleted by the
  collection pass after the orphan grace window. No key is involved and readers
  notice nothing.

  The engine is vti_rooms::blobs::migrate, shared host code over the blob index:

  - the switch is one atomic store batch (entry, the old copy's `moved:` row,
    counters, plan row, migration record), applied only while the blob's entry
    is byte-for-byte what it was when the copy began; a blob orphaned,
    collected or rewritten meanwhile is skipped and its copy discarded;
  - the bytes to move are reserved on the target (and the host's storage) at
    start, so capacityExceeded is answered before anything is copied; each
    switch converts its reservation, and the old copy keeps counting against
    its config until it is actually deleted (§6.1), so a draining config does
    not retire early (ConfigHoldings counts pending old copies);
  - a pending old copy of the same blob on the target is reclaimed under the
    lock before the copy is written, so collection never deletes what a switch
    is about to name;
  - progress is persisted (record, plan rows, blob in flight and its copy), so
    a restart resumes; tests stop a step after choosing, copying and verifying
    and check the blob stays readable and the end state is exact.

  vtc-service runs one migration at a time (rooms::migration), the one retry
  owner: capped exponential backoff with full jitter on a failed copy, then
  `paused` after eight in a row. Re-issuing the task resumes a paused migration
  without parking again, and a running or paused one is always the answer
  (item 5). A copy that does not verify is `failed` (item 3). A new migration is
  parked as Act::ChangeStorage (kind rooms.storage.migrate, template pinned in
  the server and the console); single-administrator mode waives it as for
  assign. A room with nothing to move completes at once and parks nothing
  (item 7). Each start, resume, completion, pause and failure is a
  RoomStorageChanged audit row with the requester, approvers, room, configs and
  reason (item 8). A store error kept or audited is scrubbed of URL queries and
  long tokens.

  vtc/rooms/get reports storage.migration; the rooms live-channel fingerprint
  includes each migration's state, and the console polls a running one. A
  restored backup brings a running migration back paused; the blob in flight is
  verified again on resume. New optional config: [rooms.files]
  migration_max_bytes_per_second (default 8 MiB/s), which a request's
  maxBytesPerSecond can only lower.

- **vta-sdk**: The trust-registry built-in DID template, so a trust registry can be provisioned headless ([#2252](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2252))

A trust registry (affinidi-trust-registry-rs) can now be provisioned like the
  VTC, the mediator and the did-hosting daemon: `trust-registry setup` drives a
  template FullSetup, and the VTA mints the registry's did:webvh, publishes it to
  the DID-hosting server named in `WEBVH_SERVER`, keeps its keys in the context
  and rolls the setup key over to a VTA-minted admin. Until now no built-in
  template described the registry's own document, so a headless flow had nothing
  to provision it from.

  Every service entry is an optional slot (`SERVICE_DIDCOMM`, `SERVICE_REST`,
  `SERVICE_TRUST_REGISTRY`, `SERVICE_TSP`, all defaulting to null and pruned).
  A registry advertises exactly the transports it serves, so the registry's setup
  builds the entries with its own runtime builder and passes them in. The
  published document and the one the registry serves then cannot disagree.
  `SERVICE_TRUST_REGISTRY` here is the registry's TRQP endpoint (uri = its URL),
  not the referral a community publishes.

- **voting**: Pnm elections trustee, vta/pcs/trustee/read, end-to-end tests over a mediator, and the voting service guide ([#2248](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2248))

* feat(voting): pnm elections trustee {status,step} — a trustee runs its round from the command line; vta/pcs/trustee/read (trust-tasks-tf #855)

  Nothing drove a trustee's part in a sealed or tallied-encrypted election: the VTA served every
  step, but no client carried them, and on a private board a trustee's client could not even read
  the election — the trustee tasks take its manifest, and the reads are answered only to a party
  signing as a trustee, whose key the VTA holds.

  - vta/pcs/trustee/read: the VTA signs voting/trustees/status or voting/election/show as the
    trustee, addressed to the ballot box, and nothing else. pcsTrustee; RetrySafe; not audited
    (it keeps nothing), as voter/read is not.
  - The ballot box answers voting/election/show to every trustee the manifest names on any board.
  - pnm elections trustee step <id> [--watch]: reads both, then takes every step the ceremony needs
    of this trustee now — enrol, deal, confirm (with any justifications), answer complaints against
    its dealing, keep its key share, decrypt after close — carrying each signed document to the
    ballot box's HTTPS door. Idempotent; --watch repeats every 30 s until the result is out.
    `status` shows where the ceremony stands.
  - Temporary [patch.crates-io] onto #855's branch until it is released.

- **vta**: A contact's star, petname, lists and directory link — persona/contact/*/1.1 and persona/contact/lists/*/1.0 ([#2245](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2245))

The VTA side of the member directory's personal layer (P3): what a member
  keeps *about* other people — a star, a petname, their own lists, a link to the
  community directory entry a contact was met through — lives in their own VTA,
  never at a community, so no operator holds the graph of who watches whom.

  - `persona/contact/put/1.1`: a filing may carry annotation changes, applied
    with it or not at all; the annotating form (`contactId`, no document) changes
    them without appending a revision or moving `rev`. Each annotation given
    replaces, each `removeX` removes, `lists` replaces the set; a list the
    context does not hold is `listUnknown` and changes nothing; an unchanged
    request answers `annotationsChanged: false` and writes nothing. Petnames and
    notes are kept exactly as written.
  - `persona/contact/get/1.1`: the current annotations with any revision, `lists`
    naming only lists that still exist.
  - `persona/contact/list/1.1`: `starred` always, `petname`, `lists`,
    `directoryRef` and the contact's own `displayName` (never the DID or the
    petname); filters `knownByPersona`, `changedSince`, `starred`, `listId`
    (`listUnknown`), `directoryVtcDid`; a stable order and a cursor bound to the
    filters (`cursorInvalid`).
  - `persona/contact/lists/{put,list,show,delete}/1.0`: names unique in the
    context, compared exactly (`nameTaken`), at most 256 (`tooManyLists` with
    its limit); listed by order then name with contact counts; deleting one takes
    it off every contact in one batch, revising none, echoing nothing.
  - Storage (`vta_persona::annotations`): annotations beside the contact
    (`pca:`), lists `pcl:`, both context-scoped and in the persona keyspace (so
    backed up); deleting a contact discards its annotations. No petname, note or
    list name reaches a log or the audit trail.

- **voting**: Community voting — polls, surveys and elections with blind tickets, a separate ballot box and trustee-encrypted levels (VTI-VOT-001 – 100) ([#2239](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2239))

* feat(voting): vti-voting, PCS voting tickets, casts and the ballot box

  Phase 0 of community voting (design: community voting, draft VTI-VOT-*):
  the cryptographic core on the Predicate Credential System, no wire types
  until the voting/* Trust Task family is specified.

  - registrar: the community's voting helper key, under its own deployment
    label (`<community>#voting-pcs`) and key-derivation info, so it is never
    the vetting key. Issues tickets blind under `voter/<election>`,
    sequentially under one lock.
  - voter: a fresh key per election, the blinded ticket request, the cast:
    `attest_in_context` for a hash-to-curve election point, with the
    community, election, manifest digest and ballot bytes bound into the
    context (VOT-012).
  - ballot_box: verifies on the published `hvk` alone (VOT-007); the tag is
    the per-election nullifier, recorded once under the revote rule
    (VOT-002) through an atomic NullifierStore.

  Measured (examples/scale.rs, 500 voters, release, M5 Max): issuance
  2.0 ms (~500/s per VTC), cast 3.2 ms, admit 3.0 ms (~330/s per core),
  recount 0.21 ms per ballot on 18 threads (~1 min for 300,000); a cast's
  attestation is 248 bytes compressed.

  publish = false until its first published consumer.

- **vtc**: The console offers the VTA's hosting servers — vtc/config/did-hosting/list/0.1 ([#2235](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2235))

The "Where identities are published" card on the Groups page asked an
  administrator to type a hosting server's id at the community's VTA. It now
  lists them: `vtc/config/did-hosting/list/0.1` (trust-tasks-tf #849, in
  trust-tasks-rs 0.32.8) asks the community's VTA for its registered
  `did:webvh` hosting servers and answers the ids `dids.webvh_server` would
  accept.

  - Needs `vtc.config.admin`, like the key it serves. The VTC holds no list of
    its own: every answer is the VTA's, read now, filtered through
    `did_hosting::validate` (so `local` and a malformed id never appear).
  - Refusals are the specification's: `noKeyHolder` without a configured VTA,
    `keyHolderUnavailable` when it cannot be reached, `keyHolderRefused` when it
    refuses.
  - The console shows a select of the listed servers, keeps a typed id as the
    fallback, and says why when the list cannot be read.

- **vta**: VtaPin and remoteApprover UV keys for wallet sign-in ([#2228](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2228))

Browser wallets without a PRF passkey could not approve auth/oob/grant.
  Two new UV key kinds:

  - vtaPin: the browser enrols K = PBKDF2(PIN) as verifier; a grant is
    approved by a transport-key decision plus HMAC-SHA256(K,
    "org.openvtc.uv-pin/v1|" + D), checked in constant time against a
    persisted, CAS-updated guess limit (5 wrong -> 15 min lock, doubling
    to 24 h, reset on success). Refusals oobUvPinWrong (attemptsRemaining)
    and oobUvLocked (lockedUntil). Replacing a PIN on heartbeat requires
    ext org.openvtc.uv-key-change.pinProof. The verifier is never returned,
    audited or logged (PinVerifier redacts Debug).
  - remoteApprover: the grant is approved on the member's phone. The VTA
    raises a task-consent request bound to the enrolled approver and the
    grant digest (PendingTaskConsent::bound_approver), pushes the signed
    task-consent/request/0.1, and answers oobUvPending (matchCode,
    expiresAt) until the phone's task-consent/decision/0.1 approves;
    oobUvDeclined / oobUvExpired otherwise. The approver must be
    designated by the operator (the device's stepUpApprover or an
    approver-set member), not created by the device. Candidates are
    listed via heartbeat ext org.openvtc.uv-approvers.

- **vtc**: A group's room bindings — vtc/groups/bindings/{add,remove,list}/0.1 — and renewals members collect from vtc/rooms/offers/list/0.3 ([#2227](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2227))

* feat(vtc): a group's room bindings — vtc/groups/bindings/{add,remove,list}/0.1 — and renewals members collect from vtc/rooms/offers/list/0.3

  A group can now be bound to a room the community owns (trust-tasks-tf #843).
  Every member of the group is offered admission to it, keeps it while they stay
  in the group, and loses it when they leave, unless something else still covers
  them.

  - bindings/add, remove, list: a manager of the group who also holds
    `vtc.rooms.manage`, after the gesture bound to the document that
    `vtc/rooms/community/members/add` takes. Room bindings are not parked:
    community room changes never are. A grants or role binding is refused
    `kindNotServed` (item 7) and nothing is stored. Codes witnessed: notFound,
    roomNotFound, bindingExists, tooManyBindings (64), kindNotServed;
    bindingNotFound; list's notFound, answered alike for a group that does not
    exist and one the caller may not manage.
  - `groups::bindings` is the reconciler, the one owner of every effect. It runs
    each minute and whenever a group's members or bindings change.
    - Offers: it offers each active group member admission through the normal
      offer path, and records the offer only after the community's VTA issued its
      credentials.
    - Sources: it keeps `MemberRecord::sources`, the bindings (`gb_…`) that cover
      an admission, plus `direct` where an administrator admitted the member.
    - Removals: it drops a source when the member leaves the group or the binding
      goes. An admission with no source left is owed a removal
      (`DepartureCause::LeftGroup`), driven by the departures worker exactly like a
      departure from the community. A direct admission is never removed this way.
    - Renewals: within a third of `validFor` of expiry, it renews an admitted
      member's membership and authority, the same actions and never an
      invitation. The renewed `validUntil` becomes the admission's own.
    - Ending a binding: a binding being removed is deleted once nothing names it.
      Deleting a group puts its bindings into removal.
  - vtc/rooms/offers/list/0.3: 0.2's offers, and on the first page the `renewals`
    of the admissions the member holds, each listed until what it renews expires.
    A removal drops the pending renewal.

  The error-code census ceiling rises from 15 to 19. bindings/add declares four
  codes only a grants or role binding can reach: groupNotEligible,
  unknownCapability, unknownRole and exceedsBinderAuthority. They are baselined
  until grants are provisioned from groups.

- **vta**: Rooms/keys/act/0.6 — completes vtc/rooms/offers/list/0.3, so a member collects the renewals of the rooms they hold ([#2226](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2226))

* build: trust-tasks-rs 0.32.6, which carries vtc/rooms/offers/list/0.3 and rooms/keys/act/0.6 (trust-tasks-tf #843)

- **vtc**: Appointing group managers — vtc/groups/managers/{add,remove}/0.1, with a departed granter's appointments reviewed ([#2217](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2217))

A group manager is `vtc.groups.manage` qualified `group:<groupId>`: a resource
  grant on the manager's access-control entry, beside its role and never inside
  the role's ceiling. So a member with no administrative role may manage a group
  (trust-tasks-tf #833).

  - managers/add: a manager of the group, or a holder of the unqualified
    capability, appoints an active member. The grant is delegated by the signer,
    who covers it by managing the group. It is written under the git-namespace
    write lock, which `acl/*` writes re-read resource grants under, so a racing
    role change keeps it. Codes: notFound, entryNotFound, alreadyManager (by a
    grant or by managing every group).
  - managers/remove: a manager steps down, or a holder of the unqualified
    capability ends another manager's appointment. Managers of one group do not
    remove one another. Holding the capability unqualified is no appointment
    (`notManager`).
  - A delegated grant (VTI-ACL-071): when a granter leaves the community or no
    longer manages the group, the directory's pass puts the appointment under
    review. It raises an `acl.grants.review` item listing it under
    `groupGrants`. Approving re-affirms it under the approver, and declining or
    letting the deadline (the action lifetime) pass withdraws it. A granter back
    behind it clears the review.
  - Deleting a group withdraws every appointment to it.

- **vtc**: Community group membership — vtc/groups/members/{add,remove,list}, join, leave, requests/{list,decide}, and each member's group credential ([#2216](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2216))

Membership for static groups (design §9), built on the group lifecycle.

  - members/add and members/remove are for the group's managers; members/list
    is for whoever the group shows its members to.
  - join and leave are for an active member, for themselves: `open` joins where
    the `groups` policy allows, and `request` records a request. requests/list
    and requests/decide are for managers, and nobody decides their own request.
    An approval re-checks that the requester is still an active member and the
    group still takes requests.
  - Where the group issues credentials, admitting a member first has the
    community's VTA sign, as the group's DID through `keys/sign-document`, a DTG
    `MembershipCredential` to the member's membership DID. It is offered with
    the group's authority credential on the credential-exchange path, and only
    then is the membership recorded. A VTA that does not answer or refuses
    records nothing. There is no status list per group (VTI-CRD-014): expiry is
    the revocation.
  - members/list projects each member's fields exactly as
    `vtc/directory/entries/show` does for the caller. Pending members go only to
    managers, and `credentialValidUntil` only to the member and managers. A
    request's note goes to managers only, and a declined requester never sees
    the reason. Every list cursor is bound to its caller and filters.
  - The directory's `groups` audience now counts the groups both belong to
    whose member list the viewer may see, so a group hiding its members never
    reveals them through somebody's card. Groups now fill `Viewer.groups` and
    `Subject.groups`.
  - Departure ends every membership and withdraws pending requests, before the
    card's own departure. Deleting a group withdraws its pending requests.
  - The member portal's sign-in key may sign `vtc/groups` as the member
    (`signingScope`).
  - New `GroupMembershipChanged` audit event, by reference only.

  Four more declared codes are baselined until dynamic groups or authority
  bindings exist, raising the error-code census ceiling from 11 to 15:
  `members/add:dynamicGroup`, `members/add:exceedsRoleCeiling`,
  `members/remove:dynamicGroup` and `leave:alreadyOptedOut`.

- **vtc**: Community groups — vtc/groups/{create,update,delete,list,show}/0.1, each group with its own VTA-held identity ([#2215](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2215))

* build: trust-tasks-rs 0.32.3, which carries the vtc/groups/* family (trust-tasks-tf #831, #833)

- **vta**: A PRF-sealed UV key for wallet sign-in approvals (`prfSealedKey`) ([#2208](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2208))

The VTA signs an auth/oob/grant only on a task-consent/decision made by the
  device's enrolled UV key. Two kinds existed: a phone's biometric-gated
  hardware key, which signs the decision itself, and a WebAuthn passkey, whose
  assertion the device's transport key carries as evidence. The browser plugin
  used the second, which needs its own ES256 credential beside the wallet's PRF
  unlock passkey — on Chrome on Linux, a security key and three PIN rounds.

- **vta-sdk**: The vtc-group built-in DID template, a community group's own identity ([#2206](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2206))

`vtc/groups/create` has the community's VTA mint each group a DID of its own,
  which then issues the group's membership credentials under an authorization
  credential from the community. `vtc-group` is that identity's shape.

  It is a did:webvh with a signing key (assertion and authentication) and a
  key-agreement key. It has no service, because nothing delivers messages to a
  group yet; group messaging will add one by a DID update. It has no name,
  description or label, so resolving the DID says nothing about the group. It
  requires `WEBVH_SERVER`; `WITNESSES` is optional. Its methods are numbered from
  `#key-1`, and the key records follow the document, as the `room` template's do.

- **vtc**: Credential-sourced directory fields — vtc/directory/card/present/0.1 ([#2205](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2205))

A member fills a `credential`-sourced field (type `claim`) by presenting a
  credential. The community keeps only the claim each named field reads, badged
  with its issuer, and discards the presentation.

  - Verification (`directory::present`) reuses the community's presentation
    verifiers (Data Integrity VP, SD-JWT with key binding), status-list
    resolution and issuer trust. The binding is the presentation's signed
    `nonce` (the request's `id`) and `domain` (the community's DID); a proof
    that also states `challenge` or `domain` must agree (trust-tasks-tf #831).
  - The holder must be the member (item 3): their DID, or for an SD-JWT, a key
    their DID document lists for `authentication` that the key-binding JWT's
    `kid` names. A credential naming a subject must name them. A presentation
    another member obtained is `presentationInvalid`, and the reason is logged,
    never answered.
  - Each field's `ClaimSelector` decides type, issuer and claim (item 4). With no
    `issuers` list, an issuer is accepted on the join criteria's `recognised`
    rule: the community's own DID, one its trust registry recognises, or one its
    swiyu trust vouches for.
  - Only the `VerifiedValue` is written (item 5): value, issuer, credential type,
    `verifiedAt`, `validUntil`. Visibility is untouched, the write is audited by
    reference, and the presentation is dropped before the card is written
    (item 6).
  - A value whose `validUntil` has passed is hidden from every projection at
    once, and the directory's hourly pass withdraws it from the card, audited by
    `expiry` (item 7).
  - `VerifiedPresentation` gains `types` and `valid_until`, read before the
    claims narrow to the subject. DI credentials are also held to the VC 1.1
    validity names.

  The member portal and the console show a verified value with its type as the
  badge. Presenting from the portal waits on the wallet offering it.

- **vtc**: Administrators' notes and the directory export — vtc/directory/notes/{append,list,export}, vtc/directory/export (VTI-DIR-030 – 033) ([#2203](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2203))

Administrators can keep notes about a member and export the directory, as the
  member-directory design's P4 sets out.

  Notes (`directory::notes`) are kept apart from cards and never reach a card or
  any projection (VTI-DIR-030). They are append-only: a redaction is a later note
  naming the one it withdraws, and a redacted note's text is withheld from every
  later read (VTI-DIR-031). A new capability, `vtc.directory.notes`, sits in the
  community-admin ceiling only. Each append, list and export is audited
  (`DirectoryNoteAccessed`) before it answers, by reference and never by text. A
  departed member's notes are purged with their card under `Disposition::Purge`,
  and otherwise kept for the retention period and then erased by the directory
  sweeper.

  `notes/export` gives a member's notes back to them whole. It takes an
  operation-bound step-up and is audited `Critical` (`DirectoryExported`,
  VTI-DIR-032). `vtc/directory/export` (`vtc.directory.admin`) pages every entry
  as JSContact, using the external card's fixed mapping over every field. The
  step-up is taken on the first page, the cursor is bound to the caller, and the
  export is audited once, `Critical`, with its count (VTI-DIR-033).

  The console gains a notes card on the member page and an export on the
  directory's Entries tab. Disclosure now states `adminNotes: true`.

- **vta**: Keys/sign-document — a Data Integrity proof made only as the DID a document names ([#2200](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2200))

The VTA now serves keys/sign-document/0.1: an eddsa-jcs-2022 proof over a JSON document from a key that never leaves the VTA. It is what lets a member whose key their agent holds sign their external directory card (vtc/directory/card/publish, whose card names the membership DID as `issuer` for exactly this), and it is how a producer issues a credential as a DID without holding its key.

  The checks run in the specification's order:
  1. The `sign-document` capability. `sign` is not accepted in its place, because this VTA frames keys/sign payloads and a `sign` grant was never given with an issuer binding.
  2. The document's own checks: `proofPresent`; `documentInvalid` for `noSigner`, `signerMalformed` or `notCanonicalizable` (integers beyond 2^53 are refused, not rounded).
  3. The key: in scope, active, Ed25519.
  4. The issuer binding. The key must be a verification method of the DID the document names in `issuer` or `controller` (`issuerMismatch`), listed under the requested purpose (`purposeNotAuthorized`).
  5. `created` within five minutes of the VTA's clock.

  The signer DID's document is never taken from the request. A did:key's is read from the identifier, a did:peer's derived from it (`persona::own_document`), a did:webvh this VTA minted read from its own log, and anything else resolved.

  The VTA builds the proof configuration and the 64 bytes of hash data itself (`sign_formats`), with the document's @context, and `challenge` and `domain` when they are given. It signs those bytes as ProtocolDefined through the same chokepoint as keys/sign, so scope, signing policy and quota apply. The audit row names signer, method, purpose, the document's id and type, and the SHA-256 of the hash data, never the document.

- **vtc**: Directory pictures and external cards — images/upload, images/get, card/publish, card/public (VTI-DIR-046, VTI-DIR-120) ([#2199](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2199))

Members can now put a picture on their directory card, and publish their card beyond the community as a card they signed themselves (trust-tasks-tf #826, #827, #830).

  Pictures (`directory::images`):
  - `images/upload` stores the community's own encoding, never the bytes it was sent. It decodes the picture, applies its orientation, scales it to at most 512 px and encodes it afresh, so no metadata block survives and the digest links nothing across communities (VTI-DIR-051).
  - It reads PNG, JPEG and WebP through the `image` crate, pure Rust, with decode limits. A picture that claims more pixels than are decoded is `tooLarge` (tf #829).
  - An upload belongs to its writer: a member's entry, or the directory's administrators. `card/update` and `card/assert` accept only a picture the writer uploaded, or the one the field already holds, so a digest seen on another card never puts that picture on yours.
  - An upload no card takes up within 24 hours is erased, and so is a picture no card holds any longer.
  - `images/get` projects the entry for its caller exactly as `entries/show` does. A caller the directory does not answer is the public, answered only a picture on a published external card. Every refusal is the same `notFound`.

  External cards (`directory::external`):
  - `card/publish` accepts a JSContact card only when it is exactly the member's public values in the fixed mapping and names their membership DID as `issuer`. It must be signed by that DID for `assertionMethod`. A delegated portal key never publishes, and the member needs registry-publication consent.
  - The card is stored exactly as received and served by `card/public` to anyone, signed or not.
  - `cardDigest` covers the card with its proof. `dtg_credentials::digest_multibase_json` strips the proof, so it is not used here.
  - The recognition record carries `context.directoryCard` (purpose, entry, digest, `readWith`). The syncer reads the card at dispatch time, and the audit tail queues a re-publication on every publication and withdrawal.
  - A card is never served stale. Every serving path reconciles it against the member's current public values first; a changed value withdraws it to `awaitingSignature`. Card writes, field changes and the hourly directory pass reconcile too, so a policy change or a suspension is caught, and the pass re-queues a recognition record whose pointer is wrong.
  - Withdrawal stops serving and erases at once, then removes the pointer. It happens when the member turns `external` off, when they withdraw registry consent (`members/update`), and before anything else at departure (VTI-DIR-120).
  - `[directory] external_cards` (default true) lets an operator turn publication off. The disclosure statement reads it together with the dispatch table.
  - The default `directory` policy gains a route for the one public question, what an external card may carry. A shipped default without that route is replaced at boot while it is still the workspace's own row.

  Member portal:
  - Members choose a picture on Your card; the portal scales it down in the browser before sending.
  - Other members' pictures are shown only once their bytes match the digest the card names.
  - The portal shows where an external card stands and offers Stop publishing.
  - Fixed: saving Your card used to send `external: false` unconditionally. It would have withdrawn a published card on every save; it now sends the card's own value.

- **rooms**: Rooms/owner/group/add 0.3 and renew 0.2 settle a pending removal like remove 0.3 (trust-tasks-tf #824) ([#2197](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2197))
- **vtc**: The directory's disclosure statement — vtc/directory/disclosure 0.1, and join manifest 0.4 carries it (VTI-DIR-130) ([#2198](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2198))

Before anyone applies, a community offering a directory must tell them what the directory would disclose about them, and to whom, generated from its configuration (VTI-DIR-130). The VTC now does this, closing the divergence recorded in dtgwg-vti-spec#69.

- Growth types in published crates are #[non_exhaustive] ([#2196](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2196))

A new variant on a public enum, or a new field on a public struct a consumer
  can build with a literal, is a breaking change in a published crate. It kept
  happening on types that were always going to grow (#1231, #1234, #1244, #1247,
  #1250); #1262 fixed it for Capability and AuditEvent only.

  This marks the rest once. 143 enums are marked: every error and refusal enum
  (VtaError, AppError, ...) and the growth vocabularies (kinds, statuses,
  reasons, codes, transports, SealedPayloadV1). 32 structs are marked: config
  and response bags that no caller builds with a literal. Adding the attribute
  is itself breaking, once. After it, additions to these types are minor
  changes.

  Left exhaustive on purpose, and pinned that way by the census:
  VerifiedAssertion, AssertionProof, ActScope, ApproveScope, ContextDirection,
  SigningDomain, TokenStatus and Role. For each of these, every arm must be
  considered, and a downstream wildcard would be the bug.

  Every downstream match in the workspace gets a `_ =>` arm that takes the most
  restrictive or most generic reading: an internal error, a hidden or refused
  entry, a stale attribute. None is unreachable!().

  vta-sdk/tests/non_exhaustive_census.rs fails on a public enum in a published
  library crate whose name ends in Error, Refusal, Violation, Kind, Event,
  Status, Capability, Reason or Code and that is not #[non_exhaustive], unless
  it is listed as deliberately exhaustive with a reason. It also fails when a
  listed enum gains the attribute or disappears.

- **vtc**: The member portal's directory — signing delegated by auth/oob 0.2 ([#2190](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2190))

A member reads the directory and edits their own card from the portal, signed
  by the browser's sign-in key the member lets act for them in the directory for
  that session (trustoverip/dtgwg-trust-tasks-tf #820, auth/oob/grant/0.2).



### Changed

- **rooms**: Rooms/create's payload is the generated type, not a hand-written copy ([#2253](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2253))


### Fixed

- **voting**: Trustees and voters act only on signed steps, the community authorizes decryption, the key needs t dealers, ballots bind their tag ([#2254](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2254))

* chore(deps)!: trust-tasks-rs 0.33, affinidi-messaging-sdk 0.38, affinidi-tdk 0.29 and the mediator 0.44 crates; an mdoc presentation binds the OpenID4VP 1.0 handover

  The release train behind trust-tasks-rs 0.33 (affinidi-tdk-rs #963, affinidi-messaging-mediator
  #25). These versions move together because the messaging SDK's public API carries
  `trust_tasks_rs` types, so the workspace takes them in one step:
  - trust-tasks-rs 0.33.1, which carries the voting hardening specifications of trust-tasks-tf
    #860;
  - the trust-tasks-* transport crates at 0.33;
  - affinidi-messaging-sdk 0.38;
  - affinidi-tdk 0.29;
  - affinidi-messaging-mediator-{admin,tui} and affinidi-messaging-test-mediator 0.44.

  affinidi-tdk 0.29 re-exports affinidi-mdoc 0.4 (affinidi-tdk-rs #961), which implements
  OpenID4VP 1.0 Final's mdoc handover (Appendix B.2.6.1): `[client_id, nonce, jwk_thumbprint,
  response_uri]`. That replaces ISO 18013-7's `mdocGeneratedNonce`. A DeviceAuth signed over the
  old handover verifies at no 1.0 verifier, so the holder's `Oid4vpSession` changes shape:

  - **Breaking (vta-sdk):** `mdoc_generated_nonce` is removed. In its place is an optional
    `jwk_thumbprint`, the base64url SHA-256 thumbprint (RFC 7638) of the key the verifier
    encrypts its `direct_post.jwt` response to. It is absent for an unencrypted response, which
    the handover encodes as CBOR `null`. The field has no specification of its own and nothing in
    the workspace sent it.
  - A new test checks that the DeviceAuth verifies against exactly that transcript, and against
    none without the thumbprint or with another nonce.

  The test mediator 0.44 still asks for affinidi-tdk 0.28, so dev builds hold that copy beside
  0.29. Both share one messaging SDK and one trust-tasks-rs, and nothing passes a type between
  them.

- **rooms**: A room host's DID advertises TrustTaskHTTPS, and rooms/create accepts retentionPolicy ([#2247](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2247))

Found setting up a room from the wallet's console, which stopped at step 2 for
  a host minted from the room-host template.

  - The room-host template published its rooms/* surface as VTARest. A room host
    is not a VTA; the HTTPS binding's service type is TrustTaskHTTPS, which is
    what every Trust Task client — the wallet's console included — looks for, so
    the console found no endpoint and refused to continue. The VTA's own sender
    reads either; this makes the template say the right thing. Hosts minted from
    the old template need their DID updated.
  - rooms/create/0.1 declares retentionPolicy (and ext), and rooms/owner/register
    0.2 forwards retentionPolicy, but both hosts parsed rooms/create into a
    hand-written type with deny_unknown_fields that had neither — so any room
    registered with a retention policy was refused as malformed, and the policy
    was hard-coded to chained. CreateRoomBody gains both members and room-host
    and the VTC store the owner's choice (chained when absent); a fromJoin room
    then refuses epoch links, as it already would.
  - data-rooms §8.1: --listen is opt-in and when it is needed, enrolment and the
    scoped admin grant room-host prints, the TrustTaskHTTPS endpoint, and that a
    private room is not served yet.

- **rooms**: A read catches up on missed commits and the room's history before refusing; the portal says why a record will not open ([#2231](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2231))

In any room with more than two members, every membership change left every other
  member a commit behind, and every new member held nothing sealed before they
  joined. The only repairs were `pnm rooms keys commit --host` and `pnm rooms keys
  backfill`, by hand, and the wallet and member portal ran neither, so records showed
  "Did not open" in both directions.

  rooms/keys/read now repairs before it refuses (trust-tasks-tf #848, amending the
  read/0.1 draft): it fetches and applies the commits the host relays for a newer
  epoch, or fetches the epoch links for an older one, from the same host, as the same
  persona, under the same read grant, at most once per read, never for a removed
  member. It is serialised per member, and waiters time out rather than queue behind a
  wedged host (R1.3). What still does not open is the declared
  rooms/keys/read:cannotOpen with details.{epoch, reason}, not malformedRequest, and
  read and backfill answer the declared hostUnreachable / hostRefused.

  Member portal: a record that does not open says why in plain words; a joined room
  has one way to open it (a direct link once shared, else "Open it here…" through
  the wallet, then straight to the room) instead of two buttons and a red
  "Joined" box.

- **vta-sdk**: Collect a stranded TSP reply, keep the DIDComm mediator on REST, refuse an unresolvable VTA DID (OpenVTC #501) ([#2219](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2219))


## [0.72.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.71.0...vta-sdk-v0.72.0) — 2026-10-18


### Added

- **rooms**: Rooms/owner/register 0.2 and group/remove 0.3 — a room's revocation list is reported and redelivered, and a refused redelivery never loses a withdrawal (trust-tasks-tf #821) ([#2191](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2191))

* feat(rooms)!: rooms/owner/register 0.2 and group/remove 0.3 — a room's revocation list is reported and redelivered, and a refused redelivery never loses a withdrawal (trust-tasks-tf #821)

  Implements trust-tasks-tf #821 on trust-tasks-rs 0.32.

  rooms/owner/register/0.2
  - A registration the host accepted answers success whatever became of the
    room's revocation list, with `revocation {head, status, code?}`: `inForce`
    only when the host answered with that list's head, `refused` with the host's
    code, `pending` otherwise (item 3). `hostUnreachable` / `hostRefused` report
    the registration alone, now mapped from the host's answer (they were bare
    task failures before, at 0.1 too; the census baseline loses both rows).
  - The outstanding delivery (room, host, sequence, and the persona whose `admin`
    grant delivers it) is retained durably *before* the delivery is attempted, so
    a process dying mid-delivery leaves it for the sweeper.
  - `trust_tasks::room_list_delivery` is the single retry owner (item 4): every
    30 s it attempts what is due, as that persona under authority confined to the
    persona key's own context, delivering the latest list held; capped
    exponential backoff (30 s .. 1 h) with full jitter; `inForce` and `refused`
    both end it, and a refused list is never delivered again (item 5). `stale`
    with no later list of this agent's own is logged at warn with
    `security_alert` as possible key equivocation. Remote first: the record is
    dropped only after the host's answer. Any delivery that reaches the host
    (revoke, a removal) settles it; a revoke the host refuses ends it.
  - 0.1 is still served as before: a failed delivery is refused with a message
    saying the room is registered and naming `pnm rooms owner revoke`.

  rooms/owner/group/remove/0.3
  - Item 8.2, by refusal code, when a pending removal's list is refused on
    redelivery: `listInvalid` / `entryNotPermitted` / `sequenceConflict` discard
    the whole removal (the list only while it is still the one held;
    `sequenceConflict` surfaced as equivocation); `stale` with a later held list
    delivers that list and confirms the withdrawal through it; anything else
    discards the advance and keeps the list. Whatever is discarded, the request
    is refused and does none of its own work: `earlierRemovalRefused`
    `{member, code, listKept}` at 0.3; `hostRefused` with the same details at
    add / renew / remove 0.1.
  - The settle path is shared, so this fixes every version: 0.2 used to discard
    the list on any refusal and carry on, losing an entry a host may enforce.
    0.2 has no `earlierRemovalRefused`, so it answers its closest declared code,
    `hostRefused` at `stage: revocation` (details closed to `{stage, code}`),
    with the earlier member and whether the list was kept in the message.
  - An unanswered epoch query while settling now carries `details.stage:
    advance` at 0.2/0.3, which their schema requires.

  Clients
  - SDK: `room_owner_register` asks 0.2 and falls back to 0.1 on
    `unsupportedType`/`unsupportedVersion`, returning 0.2's response;
    `room_group_remove_v0_3` asks 0.3 and falls back to 0.2. Both new URIs are
    classified in `retry_safety` (RetrySafe / Keyed) and in the budget set.
  - pnm: `rooms owner register` says plainly when the list is not in force and
    prints the `pnm rooms owner revoke` fix (never re-register);
    `rooms owner group-remove` uses 0.3 and explains `earlierRemovalRefused`.
  - VTC: community `members/remove` and the departure worker ask
    `group/remove/0.3`, falling back to 0.2; an `earlierRemovalRefused` is
    surfaced to the administrator as `keyHolderRefused` saying what to do.

  trust-tasks-rs 0.32 breaks handled
  - `SealedRecord` gains `version` ([#816](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/816)): `pnm rooms file get` now opens and
    verifies at `sealed.version`, which the previous release could not read.
  - The device `Capability` enum gains `sign-document` ([#819](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/819)): this VTA neither
    grants nor serves it; mapping goes through serde, so nothing else moves.



## [0.71.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.70.0...vta-sdk-v0.71.0) — 2026-10-18


### Added

- **rooms**: Every surface shows a member the same community rooms, and finishes an acceptance any other began ([#2186](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2186))

* feat(rooms): every surface shows a member the same community rooms, and finishes an acceptance any other began

  A member reaches their community from several surfaces — the member portal
  through their wallet, pnm, OpenVTC — and each kept no shared view: offers/list
  drops an accepted offer after seven days, so a room accepted in one surface
  was invisible to the others after that, and an acceptance one surface began
  could be finished by no other (its mint replaced the private half the kept
  Welcome is sealed to, and the community answered alreadyAccepted).

  VTC
  - vtc/rooms/memberships/list/0.1: the community's own record of the signer's
    admissions to the rooms it owns — offered, admitted, removed; never a
    withdrawn offer, never a credential — with repeatAcceptUntil while a sealed
    admission's Welcome is kept. Answers only an active member, for themself.

  VTA
  - rooms/keys/key-package/0.2: returns the outstanding KeyPackage for the same
    room, member and invitation (alreadyMinted: true, original expiresAt), and
    mints only otherwise; serialised so concurrent requests get the same one.
    RetrySafe, where 0.1 is Keyed.
  - rooms/keys/welcome/0.1: a Welcome under a spent invitation, for the member
    who joined with it, is alreadyJoined (welcome/0.1's rule) rather than
    "invitation already used" — so a surface finishing another's acceptance
    reads it as success.
  - rooms/keys/act/0.5: 0.4 ([#2183](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2183)), and vtc/rooms/memberships/list/0.1 —
    COMMUNITY_TYPES, 0.4's OFFER_TYPES_0_4 and memberships/list. 0.3 and 0.4
    refuse memberships/list (their schemas' type pattern); an acceptance's
    KeyPackage may come from key-package 0.1 or 0.2.

  SDK / pnm
  - VtaClient::room_key_package_v0_2, room_act_community (act 0.5, then 0.4 and
    0.3 for the offer types an older VTA completes), unsigned_community_request,
    is_community_type.
  - pnm rooms memberships: the community's record beside the VTA's custody, as
    every surface shows it. pnm rooms offers accept checks custody first, asks
    for the KeyPackage at 0.2 (0.1 against an older VTA), and reads
    alreadyJoined as joined.

  pnm's offer steps keep #2183's OfferStepError and offers/list 0.2 to 0.1
  fallback, now through room_act_community.

  trust-tasks-rs floor 0.31.16.

- **vtc**: Vtc/rooms/community/members/remove 0.2 — a removed member is refused at the room's host at once ([#2175](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2175))

* feat(vtc): vtc/rooms/community/members/remove 0.2 — a removed member is refused at the room's host at once

  The community half of trust-tasks-tf #804. A member removed from a room the
  community owns kept every credential the room gave them, honoured at the host
  until `validUntil`; on an `open` room removal withdrew nothing at all.

  `vtc/rooms/community/members/remove/0.2` (0.1 still served, unchanged):
  - item 2, admitted member: `open` — the community's VTA withdraws them
    (`rooms/owner/revoke`, one `subject` withdrawal, delivered to this community
    as the room's host); `attributed` — `rooms/owner/group/remove/0.2`,
    withdrawing first and then advancing (a member with no leaf is withdrawn
    alone); `private` — `group/remove/0.1`, the group alone;
  - item 3: an open offer is withdrawn, and on `open` and `attributed` its
    credentials at the host too;
  - recorded only once the VTA answered and, on `open`/`attributed`, the host
    accepted the withdrawal; a refused delivery is `keyHolderRefused`, an
    unconfirmed one `keyHolderUnavailable`;
  - item 4: the answer carries `revocation` (the list's head) and `revokedAt`
    beside `member` and, on a sealed tier, `epoch`; the `ext` notice says what
    the tier's removal does.

  The removal is one function (`rooms::departures::remove_member`) used by the
  administrator's request and by the departure worker ([#2156](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2156)), so a member who
  leaves the community is withdrawn at the host of every room it owns too. Every
  departure removal now asks the VTA, so a pass stops at the first silent VTA.

- **rooms**: Rooms/keys/act 0.4 — a member reads each offered room's description (vtc/rooms/offers/list 0.2) ([#2183](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2183))

Serve `rooms/keys/act/0.4` (trust-tasks-tf #810) beside 0.3, 0.2 and 0.1.

  - VTA: 0.4's offer row adds `vtc/rooms/offers/list/0.2` beside `0.1`, on
    the same terms — no presentation, `issuer` required and resolved without
    a room credential (recipient item 2b). `room_act::OFFER_TYPES` stays
    0.3's closed table; `OFFER_TYPES_0_4` is 0.4's, and `ActVersion::
    completes_offer` picks by the version asked, so a 0.3 request wrapping
    list 0.2 is still refused `typeNotActable` (0.3 recipient item 1).
    Dispatch, policy-gate subject (`/document/issuer`), conformance witness
    and `RetrySafe` classification as for 0.3.
  - SDK (breaking): `TASK_ROOMS_KEYS_ACT_0_4`; `room_act` and
    `unsigned_room_request` take and return the 0.4 generated types. A room
    request is asked at 0.4 → 0.3 → 0.2 → 0.1, list/accept 0.1 at 0.4 → 0.3,
    and list 0.2 at 0.4 only (`UnsupportedTaskType` otherwise).
    `is_offer_type` includes list 0.2.
  - pnm: `rooms offers list` asks list 0.2 through act 0.4 and prints each
    room's description on an `about:` line, every control character replaced.
    It falls back to list 0.1 (act 0.3 when the VTA lacks 0.4) when either
    the member's VTA or the community answers `unsupportedType` /
    `unsupportedVersion` — each party's refusal is kept apart
    (`OfferStepError`). `accept` reads the offer the same way.
  - Member portal: the offers card shows the description the wallet carries
    (`PageOffer.description`), as text, bounded to the schema's 1000.
  - Docs: community-rooms (the description gap closes; what remains is an
    older VTA or VTC), the quickstart, data-rooms, the files design note.
  - trust-tasks-rs floor 0.31.15 (the act 0.4 and offers/list 0.2 generated types).

- **rooms**: Rooms/owner/revoke and group/remove 0.2 — the owner's VTA withdraws a member at the host before it advances ([#2174](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2174))

The key-holder half of trust-tasks-tf #804. Only the room signs a revocation
  list, and the owner's VTA holds the room's key, so the VTA is where lists are
  made.

  - The list is kept with the room's key: `room_groups` (backed up, encrypted),
    `room-revocations/<roomId>`, one per room whatever persona signs. Building
    and signing a room's next list is serialized per room (owner/revoke item 3),
    signed as the room through `RoomKeySigner` — the gated oracle that mints the
    room's credentials, `ProtocolDefined` — and kept and persisted before it is
    delivered anywhere (item 4).
  - `rooms/owner/revoke/0.1`: roomSubject, noSigningKey, noAuthority, noList
    before anything is signed (item 1); the tier from registration or
    `rooms/info` when a withdrawal names anyone (entryNotPermitted on private,
    tierUnknown otherwise; item 2); `revokedAt` stamped at signing; delivered to
    every host with `rooms/revocations/put` presenting the owner persona's
    `admin`, each outcome reported (`accepted` only when the host answered with
    this list's head; item 5). A success whatever the deliveries (item 6); a
    `stale` answer is surfaced as a security signal. Before signing it asks each
    host for its list and adopts a later one the room signed (verified under the
    room's own key and a method under the room's DID) — recovery for a key
    holder restored from an old backup.
  - `rooms/owner/group/remove/0.2`: signingKeyId required, `mirrors`, `until`;
    refuses a private room (privateRoom). The commit, link and the signed list
    are retained as the room's pending advance before anything is sent (item 5);
    the list goes to the host first and nothing advances until it is accepted
    (item 6: a refused list discards the whole removal, list included, rolling
    the held list back only while nothing was built on it); then the advance (a
    refused advance keeps the withdrawal); then the mirrors (`mirrorsPending`).
    A later request settles a pending removal by delivering its list again first
    (item 8). `hostUnreachable`/`hostRefused` carry `details.stage`.
  - `rooms/owner/register` records the room's tier and delivers the list it
    holds to the host before answering, so a room moving hosts arrives with its
    withdrawals.
  - SDK: `room_group_remove_v0_2`, `room_owner_revoke`; both `Keyed` in
    `retry_safety`, in the budget's host-reaching set and the MCP guard as
    Sensitive. `room_group_remove` stays 0.1.
  - pnm: `rooms owner group-remove --signing-key` asks 0.2 and falls back to
    0.1 only on `privateRoom` — the one case the specification hands to 0.1;
    without `--signing-key` it is 0.1 and says the credentials stay valid.
    `rooms owner revoke --host … [--subject|--credential|--reset]` (no
    withdrawal re-delivers).

- TEE first-boot enrols the claim DID as the bootstrap admin instead of minting a key ([#2066](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2066)) ([#2182](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2182))

A TEE VTA's first-boot claim (`POST /bootstrap/request`) used to mint an
  admin did:key inside the enclave and HPKE-seal its private key back to the
  claimant (`SealedPayloadV1::AdminCredential`). That contradicts VTI-CLT-001 /
  VTI-CLT-002: the client generates its own key and its private key never
  leaves it. Since #1987 the claimant already arrives with a key of its own,
  the pre-registered `tee.bootstrap_claim_did`, so the enclave now enrols that.

  Server (wire version 2, `vta_sdk::tee_bootstrap`):

  - On a verified claim, under `MODE_B_LOCK` and with the same carve-out
    ordering, durability and integrity-manifest reseal, the enclave writes an
    ACL entry for the claim DID itself (VTI-CLT-010): Admin, unrestricted (as
    the minted admin was), expiring after 24h (VTI-CLT-014), and marked as a
    hand-off (VTI-ACL-054) whose granter is the VTA DID as first-boot authority
    and whose bound is an unrestricted, permanent admin.
  - The answer is an attested acknowledgement (`FirstBootAck`) with no key
    material: vtaDid, adminDid, expiresAt, producerDid and the Nitro quote. The
    quote's user_data is unchanged (SHA256(client || nonce || producer)), so
    --expect-pcr0 / --expect-pcr8 pinning works as before. Nothing is sealed,
    so no SealedPayloadV1 variant is added and none is reshaped.
  - The claim signature now binds the target VTA DID under a new domain tag:
    `vti/bootstrap-claim/v2\0 || client_pub || nonce || utf8(vtaDid)`. The
    enclave refuses a claim naming any DID but its own (403, before the
    carve-out, after the claimant check). Together with the quote this means
    the acknowledgement for a nonce can only come from an enclave holding the
    DID the claimant signed.
  - `GET /bootstrap/request` answers `{version, vtaDid}` for `--vta-url`
    clients (declared in REST_EXCEPTIONS beside the POST).
  - `acl/grant/0.1` with `ext["org.openvtc"].handoffRollover: true` exercises
    the caller's hand-off marker onto a successor the caller minted
    (VTI-CLT-017, VTI-ACL-055 - 057), via the existing `exercise_handoff`.

  Client (`pnm bootstrap connect`):

  - Signs a v2 claim, verifies the acknowledgement against the claim
    (`FirstBootAck::verify`) and the pinned image, registers the VTA, mints the
    long-term did:key locally, persists it, exercises the hand-off as the claim
    DID, confirms by authenticating as the new key, then destroys the claim key
    (VTI-CLT-033 - 035). A 403 stays the substitution signal (VTI-CLT-016).
  - Not `acl/swap-key`: a rotation preserves expiry exactly (VTI-CLT-029), so
    rotating off the expiring bootstrap entry would leave the VTA's only admin
    expiring with it, and nobody could lift it.
  - An interrupted run is resumed by re-running `connect`: a 410 for a slug
    that already registered that VTA DID (only written after a verified, pinned
    acknowledgement) continues the hand-over with the staged key.
  - `--expect-digest` / `--no-verify-digest` are removed from `connect` (there
    is no bundle to digest); `--expect-pcr0` is required, `--no-verify-pcr0` is
    the warned opt-out.

- **vtc**: Community rooms carry their own name — create 0.3 and update 0.2 write the label and description into the room ([#2179](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2179))

Implements the community side of trustoverip/dtgwg-trust-tasks-tf#807:
  vtc/rooms/community/create/0.3 and vtc/rooms/community/update/0.2, on top
  of the community-room details ([#805](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/805)).

  - create 0.3 (step 5, items 8-9): once the room is stored, the community's
    own VTA is asked (rooms/keys/profile/write, as the community, with this
    VTC as host) to write the label as the profile's `name` and the
    description as its `description` — never the tags. The answer's
    `roomProfile` is `written` only when the VTA answered written, otherwise
    `pending`; the room stands either way.
  - update 0.2 (items 10-12): a change of label or description writes the
    profile again, first reading the current one and carrying over the tags,
    emoji and ext a curator set in the room; a room made before create 0.3 (or
    one still pending) is written even when nothing changed, and that is not
    audited as a change; a tags-only change answers `unchanged`. The change to
    the owner's record never depends on the write. Update 0.1 still never
    reaches the VTA.
  - rooms::community_profile: the one retry owner for `pending` profiles — a
    record per room (`room-profile:<room>`, beside the owner's record),
    written pending before the VTA is asked and written only after it
    answered, one attempt per due room per pass with a capped backoff and
    jitter (1 min to 6 h), always writing the room's label and description as
    they are at the attempt, so a later update supersedes a pending one.
  - get/list carry ext["org.openvtc"].roomProfile (written / pending with the
    retry state / none); the console shows it on a room's page and creates at
    0.3 and updates at 0.2, toasting a `pending`; cnm rooms create/update use
    0.3/0.2 (falling back to 0.2/0.1 against an older VTC) and get/list show
    the state.
  - The community's entry at its VTA needs `room-open` for the profile tasks:
    added to the capabilities the VTA-access fix commands name, and to the
    docs. The community's own authority already confers admin, write and
    curate (create item 6), so item 12's re-issue is never needed here.
  - Both new versions dispatched, with conformance entries, OpenAPI wrappers
    (openapi.json and wire.ts regenerated) and the console manifest.

- **rooms**: A room's own profile — rooms/keys/profile/{read,write}, sealed inside the room ([#2171](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2171))

Implements trustoverip/dtgwg-trust-tasks-tf#807 on the key holder's side. A
  room's name, description, tags and emoji (RoomProfile) now live inside the
  room: one record per epoch at profile_key(E) — HKDF-SHA256 over the epoch's
  storage key, info "openvtc/room/profile/v1" || roomId || u64be(E), 16 bytes,
  base64url — sealed like any record, so the host stores one more opaque record
  and cannot tell which one names the room. An open room's is the record at
  `room-profile`, its signed body in cleartext.body.

  VTA (vta-service):
  - rooms/keys/profile/read/0.1: walks from the current epoch down (bound 32),
    fetching each location as the member under their own `read` grant,
    verifying the host's reply as rooms/keys/read does, and takes the newest
    profile it accepts (`found`, `stale` below the current epoch), stops at a
    retraction (`cleared`), or answers `absent`, with `searched`.
  - Readers decide who may name the room
    (operations::room_profile::check_statement): the SealedRecordBody rules
    (1)-(4) — no unknown member, the author's assertionMethod proof, signed for
    the location read, the host-recorded author on attributed — plus
    RoomProfileStatement items 1-4: a profile and nothing a record carries,
    sealed under the epoch that located it, issuedAt within
    [updatedAt − 1h, updatedAt + 5m], and an authority chain conferring
    `curate` or `admin` on the author at the room's scope, every link valid at
    issuedAt (vti_rooms_dtg::profile::verify_profile_authority). Anything that
    fails is ignored and reported in `rejected` with its reason and author; a
    rename by a member holding only `write` is `noAuthority` and the room keeps
    the profile before it. This VTA holds no RevocationList, so item 5 never
    applies (revocation is not retroactive).
  - rooms/keys/profile/write/0.1: refuses `noAuthority` before contacting the
    host without `write` and `curate`/`admin` (`curate` to clear); signs the
    statement as the principal (assertionMethod, through the gated oracle) with
    the room-issued chain inside, pads the signed body to a 1 KiB multiple,
    seals it under the current epoch and puts it as the member under a `write`
    grant; re-seals for the version the host assigned, then `contended`.
    `clear` retracts the current location with a `curate` grant, storing a
    profile there first when it holds none. Delegates are refused.
  - The epoch-advance re-write: rooms/owner/group/{add,remove,renew} read the
    profile before the advance and write it again under the new epoch as the
    owner once the host accepts — never failing, delaying or undoing the
    advance (tried a few times, then logged), never for `absent`/`cleared`,
    never retracting the earlier one (add 0.1 and 0.2, remove, renew; the
    speaker is HostCall::profile_speaker, so a later version reuses it).
  - rooms/keys/read does not open a profile location (answers
    ext["org.openvtc.rooms"].roomProfile) and rooms/keys/browse leaves profile
    records out, counting against everything the host listed.
  - Both tasks dispatched ([None Secret true] / [Mutating Metadata true]),
    classified RetrySafe in vta_sdk::retry_safety, counted in budget, guarded in
    vta-mcp, with conformance entries.

- **vtc**: Community-room details administrators can see, edit and track (trust-tasks-tf #805) ([#2170](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2170))

* build: raise the trust-tasks-rs floor to 0.31.14 (trust-tasks-tf #805)

  0.31.14 carries vtc/rooms/community/update/0.1, the 0.2 community-room
  create/get/list and vtc/rooms/offers/list/0.2.

- **rooms**: A member's own private name, description, notes and tags for each room they hold ([#2167](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2167))

* build(deps): trust-tasks-rs 0.31.14 — rooms/keys/label/0.1 and rooms/keys/list/0.2



## [0.70.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.69.0...vta-sdk-v0.70.0) — 2026-10-16


### Added

- **vtc**: Run membership-sync jobs waiting on a backoff now — sync-jobs/retry/0.2 ([#2154](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2154))

Adding a trust registry to a running community queues a publish job for
  every existing member, and the first failures put them on an exponential
  backoff that reaches an hour. retry/0.1 only requeues failed jobs, so an
  operator who had fixed the cause could only wait.

  The VTC serves vtc/registry/sync-jobs/retry/0.2 (trust-tasks-tf #802,
  trust-tasks-rs 0.31.13) beside 0.1: jobId accepts a pending job waiting out
  its backoff, and allWaiting brings every such job forward with a fresh
  attempt budget, each reported with from: failed | pending. An RTBF-batched
  job is held and never brought forward, whichever member names it — the
  batch window is what keeps a removal from being timed back to the request.
  An in-flight job is skipped as inFlight.

  The console moves to 0.2 and shows "Run waiting jobs now" under the queue
  tiles while any job is backing off; skip toasts name inFlight / held /
  notFound. Operator docs updated.

- **vtc-admin-ui**: Community rooms tab — create and run rooms the community owns ([#2152](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2152))

* feat(vtc-admin-ui): Community rooms tab — create and run rooms the community owns

  Data rooms gains a fourth tab, Community rooms (/rooms/community, one room at
  /rooms/community/<room DID>), shown to holders of vtc.rooms.manage — the
  owner's authority, distinct from hosting's vtc.rooms.admin. Everything goes
  through the signed Trust Task door as vtc/rooms/community/*/0.1; no REST route.

  - List: label, tier, lifecycle, admitted / offered counts, and when the
    community's own authority over each room lapses (flagged 30 days ahead).
    When [rooms.community] is absent, the tab shows the section to add from the
    list's ext["org.openvtc"].communityRooms.
  - New community room: label, tier (attributed by default; private shown but
    not offered), history, retention, storage location (for vtc.rooms.admin
    holders) and a reason.
  - A room's page: its facts and members, filtered by state. Add a member makes
    an offer (actions, days valid, reason); Remove / Withdraw says what removal
    does on the tier and the member's validUntil before anything is signed
    (members/remove producer item 1) and reports validUntil and epoch from the
    answer (item 2).

  create, members/add and members/remove use postSignedWithStepUp: the VTC's
  operation-bound step-up (passkey or step-up approver), then the identical
  document again. Refusals carry the fix (noKeyHolder, visibilityNotPermitted,
  notAMember, alreadyMember, keyHolderUnavailable with the minted DID, missing
  vtc.rooms.manage).

  The generated shapes reach the console through vta_sdk::openapi wrappers for
  the vtc/rooms/community payloads and responses, registered in the VTC's
  OpenAPI document (snapshot and wire.ts regenerated). The two listings are
  pinned in list-limits.json.

  The pages poll once a minute: the live channel's rooms topic hints on a
  create (a room registered) but carries no offer, admission or removal, and
  goes only to vtc.rooms.admin holders — a specification gap, recorded in
  community-rooms.md rather than hinted outside event 0.2 producer rule 4.

- **witness**: Witness 0.2 — the member presentation and personhood outcome evidence as spec members, and vta/witness/list ([#1068](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1068)) ([#2147](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2147))

* feat(witness)!: witness 0.2 — the member presentation and personhood outcome evidence as spec members ([#1068](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1068))

- **rooms**: Rooms/keys/act 0.3 — a member takes up a community's offer as themself, with only a KeyPackage their VTA minted ([#2148](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2148))

Serve `rooms/keys/act/0.3` (trust-tasks-tf #797) beside 0.2 and 0.1.

  - The table gains `vtc/rooms/offers/list/0.1` and
    `vtc/rooms/offers/accept/0.1`, with no presentation inserted
    (`room_act::OFFER_TYPES`, apart from the 0.1/0.2 host-bound table;
    0.1 and 0.2 still refuse them by schema).
  - Recipient item 2b: for the offer types `issuer` is required
    (`principalAmbiguous` without it, never picked for the caller), and the
    VTA acts as it only where it holds a key that DID lists for
    `authentication` and the caller may act as it (`issuerNotPrincipal`).
    No room credential is asked for.
  - Recipient item 10 (security): an acceptance's `keyPackage` is completed
    only when this VTA minted it with `rooms/keys/key-package` for that room
    and member and still holds its unused, unexpired private half —
    compared by KeyPackageRef (`room_groups::holds_key_package`), never by
    the leaf credential — else `keyPackageNotHeld`. The existing per-member
    pending-KeyPackage row is the record: a Welcome consumes it (used), its
    `expiresAt` bounds it. Completing an acceptance does not consume it, so
    a retry after a lost answer is the identical acceptance and is answered
    with the same Welcome (rooms/owner/group/add 0.2 item 8).
  - Policy and audit subject is the member, as at 0.2.

- **rooms**: Rooms/owner/group/add 0.2 — a repeated admission is answered with its Welcome ([#2146](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2146))

* feat(rooms)!: rooms/owner/group/add 0.2 — a repeated admission is answered with its Welcome

  Serve `rooms/owner/group/add/0.2` (trust-tasks-tf #795) beside 0.1, and
  raise the trust-tasks-rs floor to 0.31.11, which carries it.

  Under 0.1 a caller that lost an admission's answer and sent the identical
  request again was refused `alreadyMember`: the member had a leaf and no
  Welcome anyone could give them. 0.2 item 8:

  - The owner's VTA keeps the last admission it applied for a room —
    member, the KeyPackage's KeyPackageRef (RFC 9420 §5.2), epoch and
    Welcome — in `room_groups` (`room-admitted/<room>/<persona>`, beside the
    pending advance that already holds the same Welcome, under the same
    storage encryption and backup membership). It is discarded when the
    owner builds its next advance of the room, after 24 hours (checked on
    read, and swept by the storage thread), and with the member's group.
  - A request naming the same room, a string-equal member and a KeyPackage
    with the same KeyPackageRef is answered — after item 1 and the
    authorization checks — with that epoch and Welcome: the host is not
    contacted, the group not changed, no new Welcome built. Anything else
    for a member with a leaf stays `alreadyMember`.
  - Item 6 hands over to item 8: a pending admission settled by the
    identical request becomes the retained one and answers it.
  - 0.1 is unchanged.

- **rooms**: Rooms/keys file-key, open and act 0.2 — removed, beyondChain, and the member as act's subject ([#2145](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2145))

trust-tasks-rs 0.31.10 (trust-tasks-tf #786, #787, released in #788) publishes
  rooms/keys/file-key/0.2, rooms/keys/open/0.2 and rooms/keys/act/0.2. The
  workspace floor moves to 0.31.10.

  VTA (served beside 0.1, whose behaviour is unchanged):

  - file-key 0.2: a file sealed at or after the member's removal is
    `unknownEpoch` with `{reason: removed, removedAtEpoch}` (oracle item 4 —
    an oracle that knows of the removal MUST NOT answer `notDelivered`). 0.1's
    closed details schema has no `removed`, so 0.1 still answers
    `notDelivered` with the removal in its message.
  - open 0.2: `unknownEpoch` carries the declared closed details. An older
    epoch the retained chain does not reach is `{reason: beyondChain,
    earliestEpoch}`; 0.1 still answers it as a bare validation failure.
    `room_groups::OpenError` gains `BeyondChain` (the enum is
    `#[non_exhaustive]`).
  - act 0.2: `subjectPath` is `/document/issuer`. The policy gate evaluates
    act 0.2 against the member — `issuer`, or where it is absent the one member
    of the room the caller may act as (`room_act::act_subject`) — never against
    no subject. The 0.2 audit row names the member as its target, with the type
    and room in its detail; a 0.1 row still names the room. Recipient item 2a
    (a room-less type is completed only as its `issuer`; absent is
    `principalAmbiguous`, never a member picked here) was already this VTA's
    behaviour and is now tested at 0.2.
  - Dispatch, conformance witnesses, and `vta_sdk::retry_safety`
    (open/file-key ReadOnly, act RetrySafe) for the three new URIs.

- **vta-mobile-core**: Connect a did:peer relationship DID to its mediator for witnessing ([#1068](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1068)) ([#2139](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2139))

A wallet carries every witness document from the relationship DID: the
  witness checks the transport-proven sender against the document's issuer,
  and that DID's one mediator socket is the wallet's. A relationship DID is
  a did:peer:2 with an independent signing key V and key-agreement key E
  under their own #key-N ids. MediatorSession::connect and
  TspMediatorSession::connect derive both secrets from one did:key seed, so
  they could not open that session at all.

  - vta-sdk: TspSession::connect_with_secrets{,_on}, mirroring
    DIDCommSession's. connect / connect_on derive the did:key secrets and
    delegate. Additive.
  - vta-mobile-core: MediatorSession::connect_with_secrets(holder, secrets,
    peer, mediator) and TspMediatorSession::connect_with_secrets(holder,
    secrets, mediator), taking HolderSecret {key_id, private_key_multibase}
    records (the SecretEntry shape; Debug redacts the key). Before any socket
    opens, the holder's document is resolved and every secret must sit under
    the holder DID, name a published verification method and carry its
    public key, with an Ed25519 authentication key and an X25519
    keyAgreement key present. A wrong key is refused by name instead of
    surfacing as a mediator authentication failure.
  - docs/02-vta/witness-party.md and the witness module doc name the new
    constructors for a did:peer relationship DID.



### Fixed

- **vta-sdk**: A presign part carries uploadId only when one of its operations needs it ([#2134](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2134))

`external/credentials/issue/0.3` Conformance item 4 has a batch name
  `uploadId` exactly when an operation acts on an existing multipart upload
  (`upload-part`, `list-parts`, `complete-multipart`, `abort-multipart`).
  `VtaClient::external_credentials_issue_presign` split a batch refused
  `responseTooLarge` but copied the batch's `uploadId` onto every part, so
  splitting the checks-and-completion batch of consumer item 4 sent a lone
  `head` with `uploadId` and the VTA refused it `invalidBatch`
  (`vta_external::batch::check_batch`). Each part now keeps `uploadId` only
  when one of its operations needs it, as consumer item 5 says (clarified in
  dtgwg-trust-tasks-tf#783).

  The VTC's rooms presigner (`vtc-service` `rooms::vta_storage`) builds each
  part itself and had the same flaw, also reachable through the 64-operation
  chunking in `vti_common::blob_store::presigned`; `batch_request` now names
  `uploadId` only when an operation needs it, via the new
  `StorageOp::needs_upload_id`.

- **rooms**: Say a removed member's file key is a removal, and keep NoMatchingProtocol typed ([#2135](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2135))

Three rough edges from the end-to-end data-rooms run.

  FileKeyError gains Removed and becomes #[non_exhaustive] (breaking for
  vta-service). file_key now reads the room-removed row exactly as
  open_record_detailed does, so a file sealed at or after the member's
  removal is Removed rather than NotDelivered. On the wire it stays
  rooms/keys/file-key:unknownEpoch with reason notDelivered: the spec's
  detailsSchema for that code is closed (reason in {notDelivered,
  beyondChain}, additionalProperties false), so there is no `removed` to
  send until the specification declares one. The message says it was a
  removal, and `pnm rooms file get` now prints the same remedies a record
  refusal prints (catch up / backfill / removed), sharing one hint function.

  AppError gains NoMatchingProtocol(Box<vti_common::error::NoMatchingProtocol>)
  (peer, ours, theirs, note; boxed for clippy::result_large_err), breaking
  for vti-common. Outbound::pick_transport returned AppError::Validation,
  which the Trust Task spine renders as malformedRequest: the producer was
  told its document was wrong and lost both transport sets. It is now
  taskFailed (SPEC 8.3 defines no transport code, and the peer is not
  unavailable), not retryable, with details.reason no_matching_protocol
  plus counterpartyDid/ours/theirs; REST renders 502 with the same members.
  The SDK maps both back to VtaError::NoMatchingProtocol and the CLI prints
  which side can add which service.



## [0.69.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.68.0...vta-sdk-v0.69.0) — 2026-10-15


### Added

- **vta**: External/credentials/issue 0.3 — responseTooLarge, sized before the rate, and the VTC splits ([#2127](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2127))

* build(deps): trust-tasks-rs 0.31.8 — external/credentials/issue 0.3 (trust-tasks-tf #781)

- **vta**: Vta/witness/{open,present,accept} — the VTA is its principal's witnessed party, the client carries the documents ([#1068](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1068)) ([#2123](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2123))

The VTA side of witnessing (P3), per trustoverip/dtgwg-trust-tasks-tf#779
  (rules in vta/_shared/0.5/CONVENTIONS.md). A witness checks that each
  document's transport-proven sender is its issuer and replies to that sender,
  and the relationship DID's one mediator socket belongs to the client holding
  the relationship, so the VTA builds, signs and verifies while the client
  carries every document. The VTA never contacts the witness and never signs as
  itself. vta/witness/request/0.1 is retired upstream and not implemented.

  - open: key custody for the relationship DID (and the member DID) in the
    caller's contexts, distinct DIDs, the VRC/VMC by vault handle, the
    member-link carriage and witness resolution, all checked before anything is
    disclosed. Returns the witness/session document signed as the relationship
    DID and opens a session record.
  - present: checks the handed-back session #response against the record (type,
    issuer = witness, recipient = relationship DID, thread, witness proof)
    through VerifiedWitnessAnswer, re-reads the bound credentials, and returns
    the signed witness/session/submit. Under the member link that carries a
    member presentation in ext["org.openvtc.witness"].memberPresentation.
  - accept: checks the submit #response the same way, then verifies the VWC as
    a VerifiedWitnessOutcome: witness issuer and assertionMethod proof,
    taskContext and task digest over the session document, subject and object
    digest, vwcDigestMultibase. Stores the VWC in the relationship key's context
    with both evidence documents (vault tags witness:session / witness:outcome).
    A repeated accept of the same outcome is answered again and stores nothing.

  The session record lives in a new keyspace, witness_sessions: encrypted,
  excluded from backup, cascades on DID delete, swept by the storage thread. It
  moves opened -> presented -> accepted with compare-and-set transitions.
  sessionUnknown is one answer for unknown, expired, out-of-scope and
  wrong-state sessions.

  Supporting changes:

  - Capability::WitnessRequest (witness-request) is derived by admin and
    initiator, never by application, and is not satisfied by sign.
  - persona_key_for gains a did:peer arm: the document is derived with no I/O,
    and its methods are matched against key records in the caller's contexts.
  - New [witness] config: session_ttl_secs and member_link_witnesses.
  - retry_safety: all three RetrySafe.
  - vta-mcp guard: open and present are Sensitive, accept is Mutating.
  - SDK: VtaClient::witness_{open,present,accept}.
  - trust-tasks-rs floor raised to 0.31.7.

- **rooms**: Direct uploads — rooms/blobs 0.2 straight to storage, presigned by the VTA (trust-tasks-tf #775) ([#2121](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2121))

* build(deps): trust-tasks-rs 0.31.5 floor — external/credentials/issue 0.2 (trust-tasks-tf #775)

- **vta**: Rooms/owner/group/renew renews a sealed room; pnm rooms renew refuses a sealed room ([#2112](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2112))

Implements trustoverip/dtgwg-trust-tasks-tf#773.

  A sealed room's (`attributed` / `private`) epoch is its MLS group's epoch plus
  one, so a bare `rooms/epoch/mint` moves the host and no member: every write is
  then refused as sealed under a superseded epoch, and the owner's next
  group/{add,remove} fails epochConflict. Until now a sealed room with a stable
  membership had no correct way to renew, and one way to brick itself that
  looked like a renewal.

  The VTA now serves `rooms/owner/group/renew/0.1`, the third advance beside add
  and remove, on the same remote-first machinery:

  - Item 1: `noGroup` (an open room renews with rooms/epoch/mint), `noAuthority`
    before anything is settled or built.
  - Items 2, 3, 7: `vti_rooms::sealed::SealedRoom::renew` builds a self-update
    commit (no proposal adding or removing anyone) and the epoch link on a copy;
    `room_groups::prepare_renew` retains it durably as the room's one pending
    advance, of the new kind `AdvanceKind::Renewal`, before anything is sent.
  - Items 4, 5: `rooms/epoch/mint` (epoch, link, commit, the owner persona's
    `admin` presentation, reason), signed as the owner persona; applied on
    acceptance, discarded on refusal (`hostRefused`, or `epochConflict` with
    `details.hostEpoch` on `nonSequential`), kept on an unknown outcome
    (`hostUnreachable`).
  - Item 6: any pending advance — admission, removal or renewal — is settled
    through `rooms/info` before another is built.

- **rooms**: Act as the member's persona — rooms/keys/act, seal 0.2, and read/browse/backfill as the principal ([#2107](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2107))

Implements the member-acts-as-persona half of trustoverip/dtgwg-trust-tasks-tf#771
  (trust-tasks-rs 0.31.3, now the workspace floor).

- **witness**: Vti-witness host service skeleton and witness DID template (P1, #1068) ([#2105](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2105))

* feat(witness): vti-witness host service skeleton and witness DID template (P1, #1068)

  Phase P1 of docs/05-design-notes/witness-host-service.md: the witness as an
  independent host service (VTI-KEY-007), skeleton only.

  - vta-sdk: built-in `witness` DID template (did:webvh; Ed25519 auth +
    assertionMethod, X25519 keyAgreement, #tsp + #didcomm at MEDIATOR_DID, no
    VTARest; kind `witness`) and ProvisionAsk::witness.
  - vti-witness (publish = false): two-phase VTA-provisioned setup with no
    admin-DID hand-off, keys in the [secrets] store; config with at most 10
    identities (enabled defaults to false); one supervised mediator session per
    identity (TSP + DIDComm on one socket, self-resolution gate, jittered
    backoff, MIN_HEALTHY_SESSION, graceful_shutdown on every error path); a
    socket-free dispatcher applying the SPEC 7.2 pipeline that answers
    trust-task-discovery 0.3/0.1, signs every reply with the identity's own key,
    and refuses witness/session* as unsupportedType without listing them until
    P2 serves them; shared-mediator / shared-domain correlation warnings (3.6).
  - vta-cli-common: `witness` is now a canonical built-in name, no longer an
    init alias for did-host-didcomm.
  - Dockerfile.nitro copies the new member; docs/06-witness, did-templates.md,
    CLAUDE.md.

- **rooms**: Backfill from the CLI, and say plainly when a member was removed ([#2097](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2097))

Found in a live run of a two-VTA room on a VTC:

  - A member who had just joined could not read anything written before they
    joined from the CLI: the VTA's rooms/keys/backfill fetches the history from
    the host, but nothing called it. New `pnm rooms keys backfill --room
    --host-did` (VtaClient::room_backfill) walks the chain down until the whole
    retained history reads or the host has no more.
  - `pnm rooms get` told every member who could not open a record to ask for the
    latest commit, including one whose record was older than their group. It now
    names the remedy for each case: backfill for an older record, `keys commit
    --host` for a newer one.
  - A removed member applying their own removal got GroupStateError
    (UseAfterEviction) from the key export. vti-rooms now detects the eviction
    when the commit merges and returns RoomKeyError::Removed ("this commit
    removed this holder from the group…"), and the CLI says what it means.
  - Wording: "an authority credential"; group-create's next step no longer tells
    an owner to issue credentials they already issued.

- **pnm**: Rooms owner register/invite/issue-* and rooms keys verbs — a sealed room from the CLI end to end ([#2092](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2092))

The owner's credential tasks and the joiner's key-holder tasks had no `pnm`
  verb, so a sealed room could not be run on a VTC from the command line.

  Owner (`pnm rooms owner …`), each a call to the owner's own VTA:
  - `register` → rooms/owner/register/0.1 (the VTA signs rooms/create as the
    owner's persona DID)
  - `invite` → rooms/owner/invite/0.1, writes the VIC to --out
  - `issue-membership` → rooms/owner/issue-membership/0.1
  - `issue-authority` → rooms/owner/issue-authority/0.2 (expiry required)
    Both issue verbs write to --out and/or --store the credential in this VTA's
    vault.

  Key holder (`pnm rooms keys …`):
  - `key-package` → rooms/keys/key-package/0.1, writes the KeyPackage base64url
  - `welcome` → rooms/keys/welcome/0.1, from the file group-add wrote
  - `commit` → rooms/keys/commit/0.1, one commit from a file, or every missed
    commit fetched from the host's relay (rooms/epoch/commits) with --host
  - `list` → rooms/keys/list/0.1

  Every party these name — owner, subject, member — is a persona DID the VTA
  holds, never the CLI's session key, so none defaults to the session; that
  includes `owner group-create --member`, now required. `pnm rooms create` is
  marked as the client-key path for a standalone room-host or testing.

  The SDK gains typed `VtaClient::room_owner_*`, `room_key_package`,
  `room_welcome`, `room_commit` and `room_keys_list`, built through the
  generated `trust_tasks_rs::specs` payloads and read through the generated
  responses; vtc-client gains `epoch_commits`. The keys tasks speak MLS epochs
  per their specification; the CLI converts so every number it shows is a room
  epoch. docs/02-vta/data-rooms.md now uses the verbs.

- **sdk**: Keep a Trust Task rejection's code and details ([#1952](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1952)) ([#2093](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2093))

* feat(sdk)!: keep a Trust Task rejection's code and details ([#1952](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1952))

  A rejection no other variant covers now arrives as
  `VtaError::Rejected { code, message, details }` instead of
  `Protocol("trust task failed [code]: message")`. The code was only in a
  sentence and `details` was dropped, so callers string-matched codes and lost
  data the VTA sent: `persona/profile/delete:bound`'s `details.personaDids`,
  a `versionConflict`'s `details.currentVersion`.

  `Display` is unchanged, so logs, CLI output and anything reading the text
  see the same string. New helpers `rejection_code()` / `rejection_details()`.

- **vta**: Rooms/owner/group/remove — remove a member from a sealed room's group from the owner's agent ([#2090](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2090))

The VTA now serves `rooms/owner/group/remove/0.1`, the mirror of
  `rooms/owner/group/add`, on the same remote-first machinery:

  - Item 1: `noGroup`, `notMember` and `ownLeaf` (the key holder's own leaf;
    an owner leaving hands the room on with rooms/owner/transfer). `ownLeaf`
    is answered before any host is contacted. No `admin` grant is
    `noAuthority`, before anything is built.
  - Items 2-3: the commit removing the leaf and the epoch link are built on a
    copy (`vti_rooms::sealed::SealedRoom::remove_member`, which already existed)
    and retained durably as the room's pending advance before anything is sent.
  - Items 4-5: `rooms/epoch/mint` (epoch, link, commit, the owner's `admin`
    presentation, reason) goes to the host; only an accepted advance replaces
    the live group. A refusal discards the pending removal (`hostRefused`, or
    `epochConflict` with `details.hostEpoch` on `nonSequential`); an unknown
    outcome keeps it (`hostUnreachable`).
  - Item 6: the next add or remove asks the host its epoch (`rooms/info`) and
    applies (host at the pending epoch), discards (host at the previous one) or
    discards and refuses `epochConflict` (anywhere else).

  One pending-advance slot per room (item 3). `room_groups::PendingAdd` becomes
  `PendingAdvance { kind: Admission | Removal, welcome: Option<_>, .. }`, stored
  at `room-advance:<room>` and claimed with an atomic insert-if-absent, so a
  second advance cannot be retained over a first. The admission-only row
  `room-add:<room>` is still read (its JSON deserialises with `kind`
  defaulting to `Admission`), settled like any other, and cleared with the
  slot; it is never written. `forget` clears the slot too. add and remove
  share `HostCall::{settle_pending, admin_presentation, advance}`, each with
  its own task's error codes, so a pending admission found at a removal is
  settled first and vice versa.

- **vta**: Rooms/owner/group/{create,add} — found a sealed room's group and admit members from the owner's agent ([#2088](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2088))

* feat(vta): rooms/owner/group/{create,add} — found a sealed room's group and admit members from the owner's agent

  A sealed room (`attributed`, `private`) cannot be written to until its MLS
  group exists, and the owner's half of a group — founding it, admitting a
  member — was library code only. The VTA now serves both owner tasks
  (trust-tasks-tf #763):

  - `rooms/owner/group/create/0.1` founds the group with the owner as its only
    leaf, at room epoch 1, the epoch a host records at registration. The gate
    is the one issuing the room's credentials uses — control of its signing
    key — checked by a new `keys::require_key_nameable` that applies
    `sign_payload`'s scope, status, context and caller-key-filter gates
    without signing anything. A room this VTA already holds a group for is
    refused `alreadyExists`, never replaced.
  - `rooms/owner/group/add/0.1` admits a member's KeyPackage, remote first:
    the add is built on a copy and kept as a pending admission
    (`room-add:<room>` in `room_groups`, the advanced group snapshot with its
    link, commit and Welcome) beside the untouched live group; the room is
    advanced at its host with `rooms/epoch/mint` (link, commit, the owner's
    `admin` presentation); only an accepted advance replaces the live group.
    A refusal (`hostRefused`, or `epochConflict` on `nonSequential`) discards
    it. An unknown outcome (`hostUnreachable`) KEEPS it, and the next admission
    asks the host its epoch (`rooms/info`) and applies or discards it first —
    a key holder cannot process its own commit from the wire, so the pending
    group is the only way to follow a host that did advance. The Welcome is
    returned for delivery to the newcomer's key holder, never sent to the host.
    The KeyPackage must identify `member` (`keyPackageInvalid` otherwise); a
    member already in the group is `alreadyMember`; no `admin` grant in the
    vault is `noAuthority`, before anything is built.

- **vtc**: Console Storage page, moving a room's storage, and the rooms' defaults ([#2081](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2081))

P9 part 3b (docs/05-design-notes/data-rooms-files.md §7, §8.1).

  - Storage (/storage, vtc.rooms.admin): every storage config with what it
    holds against its capacity, its credential state (never a credential) and
    its health; configs whose credential is `required` — as after a restore —
    are listed first. A config's own page probes it (optionally writing,
    reading back and deleting a canary) and shows each step, changes its
    label, capacity or default, and retires it. "New storage" creates a
    `local` config or an `s3` config through an external account at the
    community's VTA, named by its context and identifier: the form asks for
    nothing secret. Kinds and auth modes this build does not serve (ambient,
    sealed, gcs, walrus) are not offered.
  - A room's page gains "Send new uploads to other storage"
    (vtc/rooms/storage/assign/0.1). Its existing files stay where they are.
  - Create, update, retire and assign take the requester's operation-bound
    step-up and are parked for another holder of vtc.rooms.admin (§7.4); the
    screens say "Sent for approval" and link the action, never "Saved".
    Retiring the default or a config with rooms is not offered, as the VTC
    refuses both.
  - Data rooms gains a Defaults card (the design's Settings ▸ Rooms; the
    console has no Settings area): each room's and each member's limits, the
    host-wide largest file, capacity and how long a deleted file is kept,
    read-only, with the configuration sections that change them.

  To carry those defaults, vtc/rooms/list's ext["org.openvtc"].roomFiles now
  holds, when files are on, `defaults.{room,member}` (each byte measure capped
  at the host ceiling, as reported limits are), `maxFileBytes`,
  `orphanGraceHours` and `storageCapacityBytes` when set. Files off still
  answers `{ enabled: false }` and nothing else. vti-rooms gains a read-only
  BlobHost::host_limits() accessor.

  The storage response shapes are rendered from the specification
  (vta_sdk::openapi wrappers → admin-ui/openapi.json → wire.ts). Census
  updates: the list-limit census and its Rust counterpart gain
  vtc/storage/configs/list (100), the sidebar census gains Storage, and the
  console document-type manifest gains the seven storage tasks.

- **vtc**: Console room detail and Room usage pages — limits, per-member usage, activity and CSV ([#2079](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2079))

P9 part 3a (docs/05-design-notes/data-rooms-files.md §8.1): the admin
  console's view of what the community stores for its rooms, over the
  vtc/rooms/{get,usage,limits/set}/0.1 tasks #2077 serves.

  - Room detail (/rooms/<roomId>, linked from each row of Data rooms): the
    room's facts; its storage, files still on earlier configs and files
    awaiting deletion; its ten largest files by size only; its limits with
    where each came from (override, rooms policy, community default);
    per-member usage on rooms that are not private (members who added nothing
    are not listed — the host never saw them, so it is no roster); daily
    activity over 30, 90 or 365 days. From it an administrator overrides the
    room's limits, its members' default or one member's, clears an override,
    or pauses and resumes uploads (filesEnabled alone, leaving every limit as
    it is). Each change takes a reason, which the audit trail records.
  - Room usage (/room-usage): the figures grouped by room, member, storage
    config or day; rooms and configs past 80, 95 or 100 percent of a limit or
    of capacity, listed first; CSV export of what is shown, with cells a
    spreadsheet would run as a formula prefixed (OWASP CSV injection).
  - Both pages need vtc.rooms.admin, as the room list now does. Neither shows
    a record title, a file name or a file's contents: the host has none.

  The response shapes are rendered from the specification
  (vta_sdk::openapi wrappers → admin-ui/openapi.json → wire.ts), not written
  by hand. Charts are hand-drawn SVG; the console has no chart library.

  A size field is pre-filled in the largest unit that states it exactly
  ("1 GiB", "1536 KB"), so re-saving a form changes nothing it was not asked
  to. The room identifier is taken from the route as the router decoded it:
  decoding it again would turn a did:web port's %3A into ':' and ask for a
  different room.

  Census updates: the list-limit census and its Rust counterpart gain
  vtc/rooms/usage (100), the sidebar census gains Room usage, and the console
  document-type manifest gains the three tasks.

- **vtc**: DCQL trusted_authorities held at the response, not only published ([#1988](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1988)) ([#2067](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2067))

A criterion's credential query may carry `trusted_authorities` (OpenID4VP 1.0
  §6.1.1). The wallet uses it to choose a credential; the verifier still has to
  check it, and the DCQL matcher does not read it. Until now the VTC published it
  and ignored it.

  - `vta_sdk::x509_issuer::x5c_issuer` returns, beside the issuer key, the key
    identifiers of the authorities certifying it: each certificate's AKI, the SKI
    of every certificate above the leaf, and that of the anchor reached.
  - `aki` is held on both paths: a wallet response whose credential no named
    authority certifies is refused `issuerNotTrusted`, and the join criterion
    match rewrites a gated query to keys only such a credential offers. A DID
    issuer has no chain and meets no such query. The anchors still decide trust;
    `trusted_authorities` only narrows them.
  - Registration refuses what cannot be held: `etsi_tl`, `openid_federation`,
    `trusted_authorities` on a non-`dc+sd-jwt` query, an empty list, or an `aki`
    value that is not base64url.

- **vta**: Gate the TEE first-boot admin claim on a pre-registered c… ([#1987](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1987))

* feat(vta)!: gate the TEE first-boot admin claim on a pre-registered claim DID

  POST /bootstrap/request (Mode B) accepted an anonymous caller: whoever
  reached a fresh TEE VTA first claimed admin, gated only by the carve-out
  sentinel, which a hostile host can make vanish by forging its absence or
  dropping its write.

  - pnm: `bootstrap claim-did create|show|discard` mints an Ed25519 claim
    DID before the VTA exists; the private key lives only in the OS
    keyring (file store refused). `bootstrap connect --slug` signs the
    request with it and drops the key once attestation verifies.
  - vta-sdk: optional `claim_signature` on the sealed BootstrapRequest,
    over a domain tag || client pubkey || nonce.
  - vta-config: `tee.bootstrap_claim_did`, settable only via the tenant
    overlay (deny_unknown_fields kept; admin_did still forbidden),
    validated at boot and covered by the attested config digest.
  - vta-service: verify the signature, require client_did == the
    configured claim DID (403, nothing written), then the carve-out;
    burn the claim DID with the sentinel on success.



### Fixed

- **vta-external**: Probe honours VTA_ALLOW_PRIVATE_ENDPOINTS, lifecycle rule per bound prefix ([#2124](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2124))

* fix(vta-external): probe honours VTA_ALLOW_PRIVATE_ENDPOINTS; lifecycle rule per bound prefix

- **messaging**: Drop a `#response` no waiter took instead of answering it ([#1949](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1949)) ([#2095](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2095))

A reply that outlives its waiter (the messaging SDK fails pending requests
  when it reconnects at 80% of the token TTL, every 12 minutes for a 15-minute
  token) reached the VTC's DIDComm dispatcher as an ordinary request. The spine
  answered the `#response` with `unsupportedType`, the mediator refused to
  deliver that, and the pair repeated in the log every 12 minutes.

- **auth**: Logins complete behind a shared IP — per-step auth buckets, serialized challenge cap that evicts instead of refusing ([#2083](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2083))

* fix(auth)!: logins complete behind a shared IP — per-step auth buckets, serialized challenge cap that evicts instead of refusing

  Behind one address (a NAT gateway, an app host running many agents) logins
  could stop completing. A login is a challenge then an authenticate, both
  charged to one per-IP bucket: every token that refilled went to a new
  challenge, every authenticate was refused, and a client that started over
  added another pending challenge. At ten pending challenges the DID was
  refused until the cleanup sweep removed them, up to challenge_ttl plus
  session_cleanup_interval later, with a 400 a caller could not tell from a
  validation error.

  - vta-service: anonymous POST /trust-tasks is charged per step, chosen from
    the document's `type` (not the client-chosen header): auth/authenticate
    and auth/refresh each get their own per-IP bucket at the auth quota.
    `Limiter` gains `AuthAuthenticate` and `AuthRefresh` and becomes
    #[non_exhaustive] (breaking); 429s carry the new scopes
    `auth-authenticate` and `auth-refresh`.
  - vti-common: the per-DID cap counts only unexpired challenges
    (VTI-SES-003/005) and, at the cap, evicts the oldest outstanding challenge
    instead of refusing — the refusal only ever reached enrolled subjects, so
    it disclosed enrolment (VTI-SES-007). Listing, evicting and storing are
    serialized per DID. Pending challenges are indexed per DID instead of
    scanning every session. New `SessionStore::pending_challenges` (default
    `None`: a store that does not implement it keeps the count-and-refuse
    behaviour).
  - vta-sdk: auth_light retries a rate-limited authenticate with the challenge
    it already holds, until that challenge expires (at most 10 minutes), with
    jitter. Only the VTA's or VTC's own 429 is retried.



## [0.68.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.67.0...vta-sdk-v0.68.0) — 2026-10-13


### Added

- **keys**: Serve keys/sign-jws and keys/sign-csr — a verifier key that never leaves the VTA ([#1988](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1988)) ([#2057](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2057))

Custody B for the OpenID4VP verifier, VTA side. A VTC signing request objects
  with a VTA-held key, or obtaining an EUDI access certificate for one, needs the
  VTA to produce a JWS or a PKCS#10 request; keys/sign cannot, since it frames
  caller bytes under the opaque signing domain.

  keys/sign-jws/0.1 (tt-tf #749): the VTA sets alg from the key (ES256 for P-256,
  EdDSA for Ed25519), refuses alg/crit/b64/jwk/jku/x5u, checks the registered
  header members' types and that an x5c's first certificate carries the named
  key, and builds the signing input itself (RFC 8785 header and payload;
  payloadBase64Url checked canonical; integers beyond 2^53 refused). The
  specification's example signing input and its digest are reproduced in a test.

- **vta**: The VTA as hidden-vetting (PCS) engine — vta/pcs/* for clients that cannot run PCS ([#2056](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2056))

* feat(vta)!: the VTA as hidden-vetting (PCS) engine — vta/pcs/* for clients that cannot run PCS

  A community that runs hidden vetting admits an applicant on a zero-knowledge
  proof that distinct eligible vetters vetted them. Every vetter and applicant
  holds a PCS secret key, and until now the member side ran only in a client
  linking the PCS library, so a mobile wallet (Keyring) could not take part.

  The VTA now holds those keys and runs every member-side operation (design
  vetting-hidden-vetters-pcs.md §13 C7); the client carries messages and never
  holds a key. Twelve Trust Tasks (trust-tasks-tf #756):

  - applicant: applications/{create,show,delete}, verify-attestation, prove
  - vetter: root-request, root-accept, tokens/{request,accept,abandon}, attest,
    vetter/show

- **vtc**: Credential issuers known by an X.509 chain — x5c trust anchors for EUDI PID and Rulebook credentials ([#1988](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1988)) ([#2053](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2053))

An EUDI credential (the PID, or one a Rulebook governs) is issued by an https
  URL whose JWS names its key by an x5c chain, not by a DID. The VTC now trusts
  such an issuer only through operator-configured anchors, never by the chain
  alone.

  vta-sdk (feature `x509-issuers`): `x509_issuer` — `X509TrustAnchors`,
  `x5c_issuer_key` (validity, CA flags, chain signatures, ends at an anchor or a
  certificate an anchor signed, leaf key usage, leaf SAN URI = iss or dNSName =
  its host; P-256, secp256k1, Ed25519) and `issuer_jws_key`. Token Status Lists
  signed the same way verify through
  `verify_status_list_token_with_anchors` / `resolve_token_status_with_anchors`.



## [0.67.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.66.0...vta-sdk-v0.67.0) — 2026-10-12


### Added

- **services**: Complete DIDComm enable with a soft restart and a readiness wait ([#2045](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2045))

* feat(services): complete DIDComm enable with a soft restart and a readiness wait

  `services didcomm enable` published the DID document change but left the
  VTA without a running messaging runtime until the next manual restart. The
  operation now signals `ext["org.openvtc"].restarting` and performs a soft
  restart after the reply reaches the transport send boundary, and `pnm`
  waits for the restarted listener before returning.

  Also fixes a TEE fleet image that could not boot REST-only, by removing the
  baked `[messaging]` placeholder that pre-empted the tenant overlay's
  "materialize messaging only when a mediator_did is supplied" branch.



## [0.66.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.65.1...vta-sdk-v0.66.0) — 2026-10-11


### Added

- **vtc**: OpenID4VP wallet sessions — swiyu wallets present evidence for a join ([#1988](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1988)) ([#2044](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2044))

A swiyu wallet speaks OpenID4VP 1.0 over HTTPS and signs no Trust Task, so the
  applicant's own agent opens the exchange for it. The VTC now serves the whole
  round trip against an installed verifier identity ([#2039](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2039)).

  - `vtc/join-requests/wallet-session/start/0.1`: the proof signer opens a
    session for a criterion named by its `requirementsDigest` (and optionally
    their own join request). The VTC signs an ES256 request object as a JAR in
    swiyu's profile (`profile_version`, `aud` https://self-issued.me/v2,
    `client_id` `decentralized_identifier:<did>`), asking for the criterion's
    published DCQL query unchanged, with a fresh nonce, `state` and P-256
    response key, and returns the `swiyu-verify://` wallet URI. Every declared
    code is served: criterionNotFound, noWalletPresentation,
    verifierNotConfigured, requestNotFound (unknown and somebody else's alike),
    requestClosed, tooManySessions.
  - `GET /v1/oid4vp/request/{session}` answers the request object once;
    `POST /v1/oid4vp/response/{session}` accepts one `direct_post.jwt` answer.
    It is checked in order: decrypts (A256GCM) under the session key and echoes
    `state`; each presentation's issuer signature, validity and KB-JWT over the
    session nonce with the prefixed `client_id` as audience (VTI-CRD-020…022),
    one holder; status valid, never assumed (VTI-CRD-014); every issuer admitted
    by the criterion's `credentialIssuers`; the query satisfied
    (`DcqlQuery::evaluate_presentation`). Both are a declared foreign-protocol
    exception (VTI-OPS-095): REST_EXCEPTIONS and GOVERNED_UNAUTH rows, behind the
    unauthenticated governor; the response reads its body against
    `[oid4vp] max_response_bytes`.
  - `vtc/join-requests/wallet-session/status/0.1`: only the signer who opened a
    session reads it; the evidence names the wallet's holder key beside the
    applicant and each credential's query id, format, issuer and vct, never a
    claim value; a refusal names its reason.
  - New keyspace `oid4vp_sessions`, encrypted at rest, excluded from backup. A
    minute sweeper closes unanswered sessions at `expiresAt` (dropping the
    response key) and drops records an hour after closing, or when held evidence
    lapses. State changes run under one lock, so one response wins.
  - `[oid4vp]` config: session TTL, open sessions per applicant, evidence hold,
    response cap, default identity, wallet URI scheme.
  - Workspace floors: affinidi-openid4vp 0.1.4 (`direct-post-jwt`),
    affinidi-oid4vc-core 0.1.10 (`jwe`), affinidi-sd-jwt 0.1.7;
    trust-tasks-rs 0.28.1 for the wallet-session specs.

  Evidence is recorded on the session. Deciding a join on it — on the named
  request, or on the applicant's next submission — follows. P3 of
  docs/05-design-notes/oid4vp-wallet-verifier.md; docs/03-vtc/oid4vp-verifier.md
  covers operating it.

- SignInPortal in did-host-http* templates and a VTC DID self-check for wallet sign-in ([#2042](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2042))

* feat(vta-sdk): advertise SignInPortal from the did-host-http* templates

  Wallet sign-in with a trigger link (auth/oob, contract C4/C9) needs the
  service's DID document to list SignInPortal on the origin of its login
  page. DID hosting publishes <origin>/login for itself, but a node minted
  from a did-host-http* template lacked the entry, so wallets refused its
  sign-in links with "This code can't be used" (webvh.storm.ws).

  did-host-http, did-host-http-tsp and did-host-http-didcomm now declare
  SERVICE_SIGN_IN_PORTAL (null default, bare service member). When a
  template declares it and the caller does not supply it, the renderer
  derives { id: <did>#sign-in-portal, type: SignInPortal,
  serviceEndpoint: <origin of URL>/login } from URL, https only. A caller
  may supply its own entry or null to omit it. Templates for nodes with no
  login page (did-host-didcomm, did-host-tsp, didcomm-mediator) are
  unchanged. Existing DIDs are untouched; the doc explains adding the
  entry with pnm did-mgmt dids edit.

  New public helpers: sign_in_portal_endpoint, sign_in_portal_service,
  SIGN_IN_PORTAL_SERVICE_TYPE, SIGN_IN_PORTAL_SERVICE_VAR.

- **rooms**: Pnm rooms file put/get, and signed sealed bodies for rooms put/get ([#2037](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2037))

A member can now put a file in a sealed room and fetch it from the CLI, end to
  end (data-rooms-files.md P6), and `pnm rooms put`/`get` work on sealed rooms.

  Sealed record body (vtc_client::rooms::body). This implements
  `SealedRecordBody` (rooms/_shared/0.1/room.schema.json,
  trustoverip/dtgwg-trust-tasks-tf#747): the JSON inside a sealed record. It is
  signed by its author with a Data Integrity proof (eddsa-jcs-2022, or
  ecdsa-jcs-2019 for P-256) and names the room, key and version it was written
  for. `verify_record_body` is the only way to a `VerifiedRecordBody`. It
  refuses, rather than warns about, a body that:
  - names an unknown member or breaks a bound;
  - carries a proof that does not verify for `author` for assertionMethod, or
    uses another suite;
  - was signed for another location;
  - on attributed, was signed by someone other than the author the host recorded.
  There is no generated type for the body, because no host task carries it (the
  same as FileManifest).

  pnm rooms put on a sealed room:
  - reads the tier from `rooms/info`, signs the body as the operator, and seals
    it through the VTA's `rooms/keys/seal`, which seals what it is given and
    signs nothing;
  - predicts the version from the room head. The host assigns versions from a
    room-wide counter, so a write that lands at another version is re-sealed at
    the next one and rewritten over exactly what landed, up to 4 times, then
    named with the --expected-version to retry with.
  Without a file, `put` and `get` stay on records 0.1, which the VTC host serves.

  pnm rooms get:
  - verifies the sealed body before showing it;
  - reads `sealed` as the object the host returns. It had read it as a bare
    string, so it could open no sealed record.

  pnm rooms file put/get. A file is sealed and opened locally with one file's
  key from the VTA. `put` seals the file, uploads its ciphertext (begin, the
  missing chunks, commit; abort on failure), checks the committed blobRef, then
  writes a create-only record (records/put 0.2) whose signed body carries the
  FileManifest. `get` writes nothing unless every check holds:
  - the body is verified;
  - the blob is named on the record and is the one the author named;
  - each chunk matches the manifest;
  - the plaintext matches the author's digest.
  Another member's text has control characters stripped, and a file name keeps
  only its last path component, never written over an existing file. Files need
  records/put 0.2, which room-host serves and the VTC does not yet.

  Client calls:
  - vtc-client: begin/upload/commit/abort, get_blob/download_chunk, room_info,
    get_record_v2 and put_sealed_record_with_blobs, on the generated
    trust_tasks_rs types;
  - vta-sdk: VtaClient::room_seal, and
    trust_task_sign::sign_object_for_assertion for signing an object that is
    not a Trust Task.

- **vta-sdk**: Foreign-protocol DID identities — JWK key slots, an unpublished update key, P-256 slots, and a swiyu-verifier template ([#1988](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1988)) ([#2036](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2036))

A VTC that verifies swiyu wallet presentations (OpenID4VP) needs an identity of
  its own, shaped by the Swiss Profile Anchor: a did:webvh with one P-256 key
  published as a publicKeyJwk (publicKeyMultibase is forbidden), no keyAgreement,
  service or @context, the Ed25519 update key kept to the log's updateKeys, and
  portable=false. DID templates could express none of that. This adds what they
  were missing, and the template.

  - `{SLOT}_KEY_JWK`: every key slot now also renders as a JWK object (kty, crv,
    x, y, alg), beside `{SLOT}_KEY_MB`. Either publishes the slot; a JWK
    placeholder for an undeclared slot, or declared as a variable, is refused
    like its multibase twin.
  - `KeySlot::publish` (default true; **breaking** — a new public field). Only the
    `signing` slot, the did:webvh update key, may be `publish: false`, and then
    the document must not use it. Its key record is named by its did:key, as the
    log names it, instead of a guessed `#key-0`.
  - Templates that declare slots but no `ka` slot get no key-agreement key
    published or recorded.
  - Additional signing slots may be P-256 (`derive_p256`'s domain-separated
    derivation).
  - `defaults.portable: false` is binding: the VTA mints the DID non-portable
    whatever the caller asked (pnm defaults to true). Only that direction.
  - Minted key records are matched to the document by publicKeyJwk as well as
    publicKeyMultibase.
  - Built-in `swiyu-verifier` template. Mint it serverless at the swiyu
    identifier-registry slot URL, then upload the log to that slot.



## [0.65.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.65.0...vta-sdk-v0.65.1) — 2026-10-11


### Fixed

- **vta-service**: Omit highWatermark for an unwritten app-state namespace ([#2033](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2033))

`vta/app-state/list` reported the namespace counter as `highWatermark`
  even when nothing had been written, emitting 0. The response schema types
  it as a `Version` (minimum 1), so MockVta's conformance check answered
  `responseSchemaViolation` and every consumer's first sync against an empty
  namespace failed; a production VTA sent the non-conformant reply anyway.

  With no writes there is no watermark, so the member is now absent. It is
  not in `required`, and a consumer keeps the `sinceVersion` it sent, which
  is the same answer.

  Adds a client/server round-trip test covering both list modes on an empty
  namespace and the watermark after the first write.



## [0.65.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.64.2...vta-sdk-v0.65.0) — 2026-10-11


### Added

- **rooms**: Room files — file keys, STREAM sealing and rooms/keys/file-key ([#2017](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2017))

* feat(rooms): file keys, STREAM sealing and blob manifests in vti-rooms

  Adds vti_rooms::files, the construction rooms/_shared/0.1/blobs.schema.json FileManifest specifies (trust-tasks-tf #739): a per-file key, HKDF-SHA256 over the epoch storage key salted with the fileId and bound to the room and epoch; ChaCha20-Poly1305 STREAM segments whose nonce counts and whose associated data carries the final flag, so truncation, reordering and splicing fail to authenticate; one sealed segment per transfer chunk; the blob manifest and its BlobRef (sha2-256 over JCS); Padmé padding; and streaming sealer and opener that refuse a file whose plaintext digest is not the one its author signed. The manifest and digests build without the mls feature so a host can check them; the keyed half is behind mls with the rest of the member half. SealedRoom gains file_key_for_seal and file_key_for_open, walking the epoch chain as open_record does. Test vectors in vti-rooms/tests/fixtures/file-vectors.json.

- P-256 and secp256k1 members — Trust Task proofs, rotation and OID4VCI key binding ([#1988](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1988)) ([#2021](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2021))

#2010 accepted P-256 and secp256k1 for credentials others issue. A member
  holding such a key — a secure-enclave or EUDI-wallet key, `did:key:zDn…` /
  `did:key:zQ3s…` — still could not sign as one: the SDK signed Trust Tasks
  Ed25519 only, and the VTC's hex holder signatures and OID4VCI key-binding
  proof read every key as Ed25519. Every one of these now goes through
  `vta_sdk::jws::JwsKey`, so the key decides the algorithm and nothing in the
  request can choose one.

  - Trust Task proofs: the shared verifier already accepted `ecdsa-jcs-2019`
    (P-256) once phase 1 taught the VM resolver P-256 keys; a test now holds
    it. `trust_task_sign` signs `ecdsa-jcs-2019` for a P-256 holder — a private
    multibase with the `p256-priv` prefix, or a bare one beside a
    `did:key:zDn…`. The Trust Tasks framework has every consumer SHOULD-verify
    that suite, for hardware-backed signers. There is no secp256k1 Data
    Integrity suite, so a secp256k1 key signs no Trust Task.
  - `vtc/members/rotate`: the old and new signatures (hex, 64 bytes) may be
    EdDSA, ES256 or ES256K by the key that made them; ECDSA is `r || s` over
    the SHA-256 of the canonical bytes, as JWS encodes it. The `did:webvh` path
    resolves `#key-0` through `TrustTaskVmResolver` (bound to authentication,
    VTI-KEY-022, with the cached-document refresh, VTI-KEY-134) instead of
    reading Ed25519 bytes off the document. Join's REST holder binding shares
    the same verifier.
  - OID4VCI key-binding proof: `EdDSA`, `ES256` or `ES256K`, whichever the
    `kid`'s key signs; a header naming another is refused before the
    signature. `DidVmResolver::resolve_verifying_key` (Ed25519) becomes
    `resolve_jws_key`.
  - `vta_sdk::jws`: `JwsKey::from_did_key`, and `verify_signature` is public
    for signatures that are not a JWS.

  What the workspace mints, and every key `sealed_transfer` seals to, stays
  Ed25519 / X25519: the VTA's sealed credential delivery (`seal_issued_credential`)
  still needs an Ed25519 `did:key` holder, and a sign-in `sessionKey` is still
  Ed25519. Accepting more algorithms widens what VTI-KEY-013 (retirable
  algorithms) would have to retire; that requirement is already an open
  divergence in the specification's register.

- **vta**: External accounts — short-lived provider credentials with no inbound surface ([#2016](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2016))

* feat(vta): external-accounts capabilities and keyspaces

  Adds the two capabilities the external/* family (trust-tasks-tf #740) gates on: external-accounts-manage, derived by admin alone, and external-auth-use, derived by every role that holds sign (the account's binding, not the role, bounds a consumer). Both are non-additive members of the non-exhaustive Capability enum.

  Registers two keyspaces: external_accounts (settings, bindings, state) in BACKED_UP, and external_secrets (wrapped provider secrets) in EXCLUDED_FROM_BACKUP, so a portable password-protected backup is never a way to take a provider secret away. DID deletion: an account's binding names its consumer, so external_accounts blocks; external_secrets is unrelated.

  The device-binding Capability registry (device/_shared 0.2) does not list the two yet, so device listings carry them under ext until it does.

- Read IETF Token Status Lists for SD-JWT VCs, signed by the credential's issuer ([#1988](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1988)) ([#2015](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2015))

An SD-JWT VC from the swiyu stack or an EUDI issuer names its status as
  `status.status_list = { idx, uri }`, a `statuslist+jwt`. The VTC fed that
  reference to the W3C Bitstring fetcher, which could never read it (Unknown at
  every join), and the vault held such credentials Unknown for good. Both now
  read it, through affinidi-status-list 0.1.7's `token` module.

  - `vta_sdk::token_status_list` (new): `verify_status_list_token` and
    `resolve_token_status`. A list decides revocation, so it is trusted only as
    the credential issuer's: the token's `kid` must name one of that issuer's
    `assertionMethod` keys (`sd_jwt_issuer_method`), the signature is checked
    with that key's algorithm (`JwsKey`) before the payload is read, and an
    `iss` naming anyone else is refused. `typ`, `sub` = the referenced `uri`,
    `iat` and `exp` are checked by the TDK, and the list is decompressed under
    a cap. The fetch is SSRF-guarded, takes no redirects and caps the body. A
    separate Status Issuer linked by certificate chain (draft §13.5) is not
    supported; its lists are refused.
  - `vta-vault`: `StatusListResolver::resolve_token_status` (a defaulted method,
    so existing resolvers compile and refuse) is implemented by
    `HttpStatusListResolver`. `refresh_status`, which the present gate runs
    first, takes the Token path when a credential carries `status.status_list`
    and no W3C `credentialStatus`: `INVALID` → `Revoked` (terminal),
    `SUSPENDED` → `Revoked` tagged `tokenStatus:suspended` so a later `VALID`
    restores it, an application-specific or unregistered value → `Unknown`
    (VTI-CRD-012). Receive still stores such a credential `Unknown`: its status
    has not been read until that refresh.
  - `vtc-service`: `StatusListFetcher::check_token_status`, implemented by the
    verifying `HttpStatusListFetcher`. `resolve_presented_status` (join, join
    criteria, invitations) maps `VALID` / `INVALID` / `SUSPENDED` to Valid /
    Revoked / Suspended, and anything unreadable to Unknown for the join policy.
  - `affinidi-status-list` 0.1.3 → 0.1.7. `docs/03-vtc/credentials.md` gains
    *Reading another issuer's status*.

- Verify ES256 / ES256K SD-JWT-VCs from did:web and did:webvh issuers ([#1988](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1988)) ([#2010](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2010))

Credentials issued on the swiyu stack and the EUDI profiles could not be
  received or verified: the vault and the VTC verifier accepted only EdDSA,
  the vault only a `did:key` issuer, the shared resolver only a
  `publicKeyMultibase` key, and holder binding only an Ed25519 `cnf.jwk`.

  - `vta_sdk::jws` (new): compact-JWS verification over a resolved key —
    EdDSA, ES256 (P-256) and ES256K (secp256k1). The header's `alg` must be
    the one the resolved key's curve signs with, checked before the
    signature; `crit` is refused. `JwsKey::from_jwk` reads a `cnf.jwk`
    (refusing one that carries `d`), `did_key()` names a P-256 holder
    `did:key:zDn…` and a secp256k1 one `did:key:zQ3s…`.
    `sd_jwt_issuer_method` binds the issuer JWS `kid` to `iss`: a `did:key`
    issuer's own key whatever the fragment, any other DID must name its
    method with a DID-URL `kid` (VTI-CRD-002: the issuer is resolved, not
    guessed).
  - `TrustTaskVmResolver` reads a `publicKeyJwk` method (Ed25519, X25519,
    P-256, secp256k1) and a secp256k1 Multikey; PQC keys stay Multikey-only.
  - `vta-vault`: `receive_sd_jwt_vc` and `stored_claims` take the issuer
    resolver, so a `did:web` / `did:webvh` issuer resolves for
    `assertionMethod`. `receive` with `IssuerKey::None` resolves locally
    (`did:key` / `did:peer`); the VTA's issued-credential path passes its DID
    cache. A credential carrying an IETF `status.status_list` reference is
    stored `Unknown`, not `Valid`: no `statuslist+jwt` resolver exists yet, so
    its status cannot be read (VTI-CRD-012).
  - `vtc-service`: the SD-JWT-VC presentation verifier takes ES256 / ES256K
    issuers and P-256 / secp256k1 `cnf.jwk` holders.

- **vtc**: Member portal, with wallet sign-in by trigger link ([#2007](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2007))

* feat(vtc): a member portal at /members, and a home page that explains the community

  Members could not sign in anywhere: VTC sign-in admitted administrators only,
  and every session it minted read as an admin session. This adds a member
  portal as a separate application from the console, with the separation
  enforced by the daemon rather than by what each page shows.

  Member portal (`crate::member_portal`, `routes::member_portal`):
  - Only an active member signs in — a live ACL entry that is not expired,
    suspended or an `application` entry, plus a member record that has not been
    removed — checked at challenge (VTI-SES-006/007 via the shared handler), at
    authentication, on every refresh and on every request (VTI-SES-020..022).
  - Sign-in by the browser wallet (SIOPv2 at `<origin>/v1/member/wallet`) or a
    portal passkey only. A passkey is added from the portal after a wallet
    sign-in; adding or removing one requires a wallet-proven session (`amr`
    contains `did`). Audited as the new `MemberPasskeyChanged` event.
  - Tokens carry audience `VTC-member` (`JwtKeys::for_audience`), so console
    extractors refuse them and the portal refuses console tokens.
  - Sessions and passkeys live in their own keyspaces (`member_sessions`,
    `member_passkeys`, excluded from backup), so a member who is also an
    administrator cannot redeem a portal refresh token or passkey at the console.
  - Cookies `vtc_member_session` / `vtc_member_refresh` are `Path=/v1/member`;
    `vtc_member_csrf` is the portal's own double-submit value, and the CSRF gate
    picks the cookie pair by path.
  - The portal is its own Vite bundle (`vite.members.config.ts`), baked by
    build.rs into `$OUT_DIR/member-ui-dist` and served at `/members/`; it loads
    no console code. In subdomain mode it is served on the API host.
  - The sign-in page carries manual install steps for the VTA Wallet extension
    (OpenVTC/vta-browser-plugin).

  Default landing page: rebuilt around a visitor who does not know what a VTC
  is — "Get started" at openvtc.net, member sign-in, capability cards (git
  across GitHub, Forgejo/Codeberg and Gitea, verifiable data rooms, access
  management, credentials, recognition), a quieter operator-console link, and
  the existing status panel. Fixes hidden status rows rendering empty.

  The step-up passkey route test now compares an unrouted response with the
  website fallback byte for byte; its old "no 'credentials' in the body" check
  tripped on the new landing page copy.

- **vta-sdk**: Wallet sign-in with a trigger link: sign auth/oob grants, enrol UV keys, advertise TrustTaskHTTPS and SignInPortal ([#1997](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1997))

* feat(vta-sdk)!: sign auth/oob/grant for assertionMethod (VTI-KEY-106)

  Adds `auth/oob/grant` to `ATTESTATION_SLUGS`, so `vault/sign-trust-task`
  signs a wallet sign-in grant for `assertionMethod`: the grant ("let this
  browser key act as me at this origin until notAfter") is the approving
  DID's attestation, which the service relies on to open a session, and it
  verifies the grant against `assertionMethod` (sign-in trigger-link
  contract C5, base design §10).

  `auth/oob/identify` stays operational and is signed for `authentication`,
  as the service verifies it; the other `auth/oob` documents are not
  attestations either. Both are pinned in the classifier tests.



### Build & CI

- Trust-tasks-rs 0.27.8, with auth/oob on its generated types ([#2011](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2011))

* build: trust-tasks-rs 0.27.8 — auth/oob, room files and external accounts



## [0.64.2](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.64.1...vta-sdk-v0.64.2) — 2026-10-07


### Added

- **vtc**: The console explains itself, uses the full width, and Recognition lists every trust record ([#1984](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1984))

* fix(vtc): the console explains what it shows, uses the full width, and marks setup steps a repository does not use



## [0.64.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.64.0...vta-sdk-v0.64.1) — 2026-10-06


## [0.64.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.63.3...vta-sdk-v0.64.0) — 2026-10-06


### Fixed

- **messaging**: A node that stops collecting its inbox is noticed, and its peers stop paying for it ([#1978](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1978))

* fix(messaging)!: a node that stops collecting its inbox is noticed, and its peers stop paying for it

  A message waits in its recipient's mediator inbox until the recipient deletes
  it, and while it waits it counts against its sender's per-peer quota
  (`limits.queue.peer`, 50). On 2026-10-05 two OpenVTC admin sessions stopped
  collecting: 49 VTA replies queued for each, and every further reply was refused
  `503 e.p.limits.queue.peer` while the VTA logged a bare "failed to send TSP
  reply" every 30 s. Sends worked; nothing came back. This makes that state
  visible from both ends and stops the stack making it worse. It needs nothing
  from an unreleased affinidi-tdk-rs.

- **vetting**: A new drip rate or live period no longer voids hidden-vetting attestations ([#1977](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1977))

requirementsDigest covered the whole hidden-vetting ext, so republishing how a
  community runs hidden vetting (dripPerTick, tickLength, vetter/token labels,
  events) moved the digest. A hidden vetter's attestation is bound to the digest,
  so every attestation in flight silently stopped counting: the proof verified
  and the join was decided request_more with nothing said. This held a live PCS
  join after the operator lowered the drip rate.

  requirements_digest now leaves those operational members out; the suite and
  keys stay covered, so an applicant still never binds to keys it was not shown.
  Label liveness is checked on its own when a proof is read.



## [0.63.3](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.63.2...vta-sdk-v0.63.3) — 2026-10-05


### Fixed

- **vtc**: An administrator may withdraw a member's registry consent, never grant it ([#1962](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1962))

A member's consent to be published in the community's trust registry is
  their own privacy decision, given with `registryConsent` on
  `vtc/join-requests/submit` and copied onto the member record as
  `publish_consent`. `vtc/members/update` let an administrator set it either
  way, so an administrator could publish someone who had said no.

  `vtc/members/update` now only lowers it. `publishConsent: true` for a
  member whose consent is `false` is refused with
  `vtc/members/update:consentGrantForbidden` before anything is written, so
  no other field in the request is applied either. `true -> false` (a
  takedown) and re-stating the current value still succeed. The only way
  consent becomes `true` is the member's own `registryConsent` on a join
  submit, including a rejoin, which writes a fresh member record.

  The specification declares no code for this, so it is minted under the
  task's namespace (Trust Tasks SPEC §8.5) as
  `vta_sdk::protocols::members::MEMBER_UPDATE_ERR_CONSENT_GRANT_FORBIDDEN`
  and listed as consumer-minted in the VTC's error-code census, which fails
  the day the specification declares it.

  A withdrawal already reaches the registry: the `MemberUpdated` naming
  `publishConsent` enqueues an `UpdateMember` job, and the syncer deletes the
  member's record (a delete, not `Departed`). An integration test now drives
  that end to end through the route.

  docs/03-vtc/trust-registry.md no longer tells operators to record consent
  for pre-#1682 members with `publishConsent: true`; that is refused now, and
  such a member gives consent by rejoining.



## [0.63.2](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.63.1...vta-sdk-v0.63.2) — 2026-10-05


### Added

- **keys**: Serve keys/sign-sshsig — git commit signing without key export ([#1957](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1957))

did-git-sign exported its persona's key with keys/export-secret on every
  commit, because keys/sign cannot produce an SSHSIG signature: it frames
  caller bytes under the opaque-signing domain tag (VTI-VTA-003/007), which
  is the point of that hardening.

  keys/sign-sshsig/0.1 (trust-tasks-tf #732, trust-tasks-rs 0.27.6) takes a
  digest, a namespace and a hash algorithm. The VTA builds the
  PROTOCOL.sshsig signed data itself and signs it as ProtocolDefined, so the
  signature verifies as an SSHSIG statement in that namespace and as nothing
  else. It is gated on a new constrained capability under VTI-VTA-007,
  `sign-sshsig` (registered upstream as signSshsig), derived wherever `sign`
  is; `sign` is accepted in its place, and an entry narrowed to sign-sshsig
  alone cannot reach the generic oracle. Scope, the context signing policy
  and its daily quota apply through the same chokepoint as keys/sign, and
  the success is audited once as keys.sign-sshsig with the namespace and
  digest. The spec's declared codes are rendered: keys:invalidArgument for a
  digest of the wrong length or an algorithm the key cannot perform,
  keys/sign-sshsig:failedPrecondition for an inactive key.



### Fixed

- **vti-common**: The secret-Debug census knows hidden-vetting token labels are public ([#1958](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1958))

#1956 added `HiddenVettingChangedData.token_labels` (the hidden-vetting audit
  row), and the workspace census in `vta-sdk/tests/secret_debug_census.rs`
  flags any `Debug`-deriving field whose name contains "token". The field holds
  label names (`token/2026-10`, `token/event/<id>`) that every applicant and
  vetter reads from the join manifest, not tokens, so it joins NOT_SECRET with
  what it holds. This turned main's `Test (workspace)` job red.

- **vtc**: Say why a PCS challenge was refused ([#1954](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1954))

A hidden-vetting proof is bound to a single-use challenge the community
  issues over vtc/vetting/pcs-challenge/0.1, and the community spends it
  when the proof arrives. Every way that spend could fail - the challenge
  expired, was already used, was never issued, or is not the one the proof
  was built over - reached the applicant as one `malformedRequest` with the
  cause in a sentence. A client could not tell "you took too long" from
  "your proof was built over the wrong challenge", which is the difference
  between "try again" and "your client has a bug".

  Each failure is now a typed `ChallengeRefusal` that travels from
  `pcs_challenge::consume` through `pcs::decide`, the vetting facts and the
  criterion evaluation to the join spine, and goes out on the Trust Task
  path under a code of its own:

  - `vtc/join-requests/submit:challengeNotIssued` (details.reason `not_found`)
  - `vtc/join-requests/submit:challengeAlreadyUsed` (details.reason `gone`)
  - `vtc/join-requests/submit:challengeExpired` (details.reason `gone`,
    plus `details.expiredAt`)
  - `vtc/join-requests/submit:challengeMismatch` (details.reason `conflict`)

  and the same four local parts under `vtc/join-requests/supplement:` when
  a supplement carries the proof. Neither specification declares a
  challenge code yet, so they are consumer-minted under the task's own slug
  (SPEC 8.5), as `requestAlreadyOpen` is; the constants live in
  `vta_sdk::protocols::join_requests` for clients to match on, and the
  error-code census lists them as consumer-minted so it fails the day the
  specification adopts them. Surfaces that carry no code keep the same 400
  `Validation`, now with a sentence that says which failure it was. The
  message never contains the challenge value.

  Single-use is unchanged: a submission still spends the challenge whether
  or not it is accepted, including on a mismatch. The row is now taken
  atomically (`take_raw`) rather than read then removed, and a spent marker
  holding no challenge - only the expiry - is left in its place so a second
  attempt is told "already used" rather than "never issued". An expired
  challenge is put back as it was so repeated attempts keep saying
  "expired". Both go at the retention sweep after `expires_at`, as the
  challenge always did; both writes are `insert_if_absent`, so a challenge
  asked for in the meantime is never overwritten. Each refusal is logged
  with its kind and the applicant, never the challenge.



## [0.63.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.63.0...vta-sdk-v0.63.1) — 2026-10-04


## [0.63.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.62.1...vta-sdk-v0.63.0) — 2026-10-02


### Added

- **vtc**: Join criteria state their own admission (Keyring VTI-13) ([#1907](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1907))

A community's join criteria are its join rules, and the VTC now decides a
  submission by them as vtc/join-requests/submit/0.3 specifies
  (dtgwg-trust-tasks-tf#710, trust-tasks-rs 0.26.1). Nothing in the service
  assumes a criterion: open admission, review only, invitation only and any
  combination are all criteria an administrator registers.

  - Criteria (vtc/schemas/accepts/{register,list,show}/0.2) carry `admission`
    (automatic | review), an optional DCQL query with `credentialIssuers`
    (community | recognised | any), `invitationRequired` and `vetting`.
    `recognised` without a trust registry is `unsupportedRequirement`.
  - The manifest (vtc/join-requests/manifest/0.3) publishes them in the order
    the community decides by — registration order, kept on replacement.
  - A submission is decided under the criterion it names by digest, else the
    first it meets, else the first published. No criteria → `notAccepting`;
    an unpublished digest → `criterionUnknown`. Superseded versions are kept
    and govern while their `requirementsGrace` lasts.
  - The host verifies the presentation's embedded credentials (proof set,
    validity window, revocation, subject = applicant) and matches the query,
    applying DCQL `type_values`, which the matcher alone ignores.
  - The host holds the policy to the criterion: unmet → never admitted or
    referred (requestMore naming what is missing); met review → refer; met
    automatic → the policy's verdict. Policy may tighten, never loosen.
    The default join.rego follows the criterion.
  - A new community is seeded once with `invited` (automatic) →
    `member-credential` (automatic) → `review`.
  - The criterion and version that governed are recorded beside the request;
    a supplement re-decides under it.



## [0.62.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.62.0...vta-sdk-v0.62.1) — 2026-10-02


## [0.62.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.61.0...vta-sdk-v0.62.0) — 2026-10-02


### Added

- **vtc**: An approved applicant can ask for its credentials again (tf#709) ([#1900](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1900))

A join can be approved while its credentials are lost in delivery: the
  persona is a member, its client stays Pending, and nothing ever re-sends a
  failed push. `join-requests/status/0.1` now lets the applicant ask for the
  credentials again, and the VTC answers.



## [0.61.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.60.0...vta-sdk-v0.61.0) — 2026-10-01


### Added

- Serve vta/webvh/dids/create/1.1, whose response states `serverless` (VTI-20) ([#1886](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1886))

A serverless did:webvh exists only in the VTA until the caller serves its
  first log entry. create/1.0 said so only by leaving out `serverId`, so a
  client could infer it but not be told. The Keyring report met a persona
  minted on a VTA with no hosting server get through whoami, contexts, mint
  and key borrow, then fail resolving a document nobody published, with an
  error naming the persona rather than the cause.

  create/1.1 (dtgwg-trust-tasks-tf#702, trust-tasks-rs 0.25.4) REQUIRES
  `serverless` in its response. The VTA serves both. 1.1 states it. 1.0 is
  answered in 1.0's shape, whose response refuses unknown members.
  VtaClient::create_did_webvh sends 1.1. CreateDidWebvhResultBody gains
  `serverless: Option<bool>` (None from a 1.0 answer or a bundle written
  before 1.1) and `is_serverless()`, which falls back to an absent
  `server_id`. `pnm did-mgmt dids create` reads it: the summary says
  "Hosting: serverless" and the hosting guidance keys off it.

  The VTA already refuses a create that names neither `serverId` nor `url`,
  so a serverless mint is always one the caller asked for. Choosing it when no
  hosting server is registered is a client decision.

  trust-tasks-rs floor 0.25.4.



## [0.60.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.59.0...vta-sdk-v0.60.0) — 2026-10-01


### Added

- **vta-sdk**: A holder client's grant hint names persona-holder ([#1885](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1885))

When the setup DID is not authorized, verify_authorization prints the
  `pnm acl create` the operator should run. For a holder client — OpenVTC, a
  personal agent — that grant also needs `--capabilities persona-holder`,
  which no role carries: the hint without it gets the client through
  provisioning and then refused the holder's attribute pool.

  `ProvisionAsk` gains `holder` (set via `as_holder()`). It changes nothing on
  the wire and is read only to word the hint, so an integration is never told
  to take holder authority. verify_authorization now takes the ask rather than
  its context.



## [0.59.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.58.1...vta-sdk-v0.59.0) — 2026-10-01


### Added

- Record the community's own identity check as a vetted/1 statement ([#1874](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1874))

* feat(vta-sdk)!: vetted/1 vetter-only members are optional and all-or-nothing

  Registry `vetted/1` (trustoverip/dtgwg-vsc-registry#24) admits the community
  itself as issuer of a statement recording its own identity check. Such a
  statement carries none of the three vetter-only members; a vetter's statement
  carries all three. The schema makes them all-or-nothing (`dependentRequired`).



### Fixed

- Keyring findings round — proof sets, verify-as-received, VTC delivery (VTI-44, VTI-45, VTI-50, VTI-56) ([#1868](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1868))

* fix(vta-cli-common): opening a bundle to inspect it keeps the request seed

  pnm, cnm and vta `bootstrap open` consumed the single-use request seed
  right after decrypting, even when they wrote nothing. The seed is the only
  key that opens the bundle, so inspecting a template bundle destroyed the
  integration's keys, and cnm's own follow-up hint (`cnm auth login
  --credential-bundle`) could never succeed (VTI-53).

  Inspection now opens with the seed kept and says where it is. pnm consumes
  it only after a successful --out write, so a refused bundle no longer costs
  a fresh request cycle either. open_armored_bundle_keeping_secret and
  consume_request_secret are now public.



## [0.58.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.58.0...vta-sdk-v0.58.1) — 2026-10-01


## [0.58.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.57.0...vta-sdk-v0.58.0) — 2026-09-30


### Added

- **vta-service**: Retire superseded REST routes; pre-session auth moves to Trust Tasks ([#1858](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1858))

* feat(vta-service)!: retire superseded REST routes; auth family moves to Trust Tasks

  Deletes the ~56 REST routes `deprecation::SUPERSEDED` marked as superseded
  by a Trust Task (acl, audit, config, contexts, did_templates, keys, webvh
  servers/dids, POST /vta/restart, the /api/trust-tasks alt spelling) and the
  always-403 POST /attestation/mnemonic stub. The REST-route half of
  `deprecation.rs` (the SUPERSEDED table, mark_superseded middleware) is
  removed now that it's empty; the unrelated SUPERSEDED_TASKS (Trust-Task URI
  supersession) table is untouched.

  Pre-session auth (auth/challenge/0.1, auth/authenticate/{0.2,0.3},
  auth/refresh/0.2) moves onto `/trust-tasks`, dispatched by a new
  family-owned bypass (`trust_tasks::auth::owns`/`dispatch_pre_session`) that
  runs ahead of the ACL-gated pipeline on all three transports (REST,
  DIDComm, TSP) — mirroring affinidi-webvh-service's `trust_tasks_auth`
  pattern. The document's own proof (required on authenticate, absent on
  challenge/refresh) is the whole of the authority these four carry, so
  there is no session and no ACL pre-filter to apply. authenticate/refresh
  0.1 are retired outright (this is a test deployment); 0.2/0.3 add
  sessionKey and delegation fields this VTA declines with a typed refusal
  rather than silently ignoring.

  Kept as tested REST_EXCEPTIONS: POST /bootstrap/request, GET+POST
  /backup/blob/{bundle_id}, GET /openapi.json, GET /attestation/mnemonic,
  GET /metrics.

  Client-side (vta-sdk, vta-mobile-core) callers move onto the Trust-Task
  form; cnm-cli/pnm-cli/vta-mcp needed no changes (already Trust-Task only).

- DTG Credentials v1 — role VACs, vetted/1 and witnessed/1 statements, IDVCs, issuerScope ([#1859](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1859))

* feat(vta-sdk)!: vetting statements are vetted/1 VSCs; role credentials are VACs

  Conform the SDK's vetting artifacts to the DTG Credentials Core
  Specification (v1 context, `issuerScope`) and the DTG VSC predicate
  registry, following the regenerated vetting specifications
  (dtgwg-trust-tasks-tf feat/dtg-vsc-conformance).

  Vetting Statement (vetting/session/0.1): no longer an
  EndorsementCredential. `sign_statement` builds a StatementCredential with
  `new_vetted_vsc` under `https://registry.trustoverip.org/dtg/vsc/vetted/1`;
  the body is `credentialSubject.object.value`, with no `type` member.
  `taskContext` and `taskDigestMultibase` are both read from the
  `vetting/session` document, which `StatementDraft::session` now carries
  in place of `task_context`, and `StatementDraft::issuer_scope` is
  `directed` or `public` (pairwise is refused by the profile).
  `verify_statement` parses through `dtg-credentials`, so the v1 context,
  the one-subtype rule and the profile are checked by the code that issues
  them; `VerifiedVettingStatement::check_against_session` binds a statement
  to the session document by id and task digest.

  - `IdentityVettingEndorsement` -> `VettedObjectValue` (no `type`; digests
    and commitment must be base58btc, as the registry schema requires).
  - `IDENTITY_VETTING_ENDORSEMENT_TYPE` -> `VETTED_PREDICATE`.
  - `VerifiedVettingStatement::endorsement()` -> `value()`; new
    `issuer_scope()`, `task_digest_multibase()`.

  Vetter role credential (vtc/vetting/vetters/grant/0.1, vetting/request/0.1):
  a community-issued VAC, `issuerScope` public, `authority` { scope:
  <community DID>, actions: ["role:vetter"], maxAttenuation: 0 }.
  `eligibility::community_role` -> `community_roles`, returning every
  `role:<name>` of a VAC the community issued in its own scope with no
  parent; `verify_eligibility_vp` parses the VAC strictly and refuses a
  non-public scope or an attenuation.

  - `COMMUNITY_ROLE_ENDORSEMENT_TYPE` removed; new `ROLE_ACTION_PREFIX`,
    `VETTER_ROLE_ACTION`, `role_action`, `role_of_action`.
  - `protocols::members::ENDORSEMENT_CREDENTIAL_TYPE` removed; new
    `AUTHORITY_CREDENTIAL_TYPE` and `STATEMENT_CREDENTIAL_TYPE`.
  - `VerdictWith::role_vec` -> `role_vac` (wire `roleVac`).



## [0.57.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.56.1...vta-sdk-v0.57.0) — 2026-09-30


### Added

- **vta**: Clear a context's DID with vta/contexts/update-did/1.1 ([#1828](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1828))

* feat(vta): clear a context's DID with vta/contexts/update-did/1.1

  Once a context had a DID it could be replaced but never removed:
  update-did/1.0 requires a non-empty `did`, and contexts/update only sets
  one. `webvh/dids/delete` refuses a DID a context still acts as and says
  "reassign it first", so a context's last DID could not be retired short
  of assigning another the operator did not want.

  Serve update-did/1.1 (trust-tasks `feat(vta/contexts/update-did): 1.1`)
  beside 1.0 through one handler. `did: null` clears — the record comes
  back with `did` absent, and clearing a context with no DID succeeds. A
  string `did` must be a DID; 1.1 is parsed into the generated
  `update_did::v1_1::Payload`, whose `PayloadDid` holds the pattern, and
  1.0 keeps its original body. 1.0 is listed as superseded by 1.1, and the
  legacy `PUT /contexts/{id}/did` now names 1.1 as its successor.

  - vta-sdk: `TASK_CONTEXTS_UPDATE_DID_1_1` (retry-safe);
    `update_context_did` sends 1.1; new `clear_context_did`.
  - pnm / cnm: `contexts update-did <id> --clear`, and
    `contexts update <id> --clear-did` (conflicts with `--did`), both on
    update-did so a context admin can do it.
  - The delete blocker offers both fixes and names update-did rather than
    contexts/update (super-admin only); its text also carried a run of
    literal spaces from an unjoined line wrap.

  Needs a trust-tasks-rs release carrying update_did::v1_1; see the TODO
  on the floor in Cargo.toml.

- **trust-tasks**: Advertise the acceptance window over trust-task-discovery 0.3 (VTI-TRN-047) ([#1817](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1817))

Both VTI node types refuse a document more than ten minutes (plus 60 s of
  skew) past its issuedAt (VTI-OPS-024). A sender holding a document before
  delivery has to know that window to decide when to issue a new attempt
  instead, and until now the only way to know it was to share the constant.
  trust-task-discovery/0.3 (trust-tasks #677, trust-tasks-rs 0.24.4) lets a
  responder state it.

  - Raise the trust-tasks-rs floor to 0.24.4, the first release carrying
    discovery 0.3, and trust-tasks-capability-client with it. Only those two
    lockfile entries move.
  - vti-common: `trust_task::acceptance::AcceptanceWindow` and
    `VTI_ACCEPTANCE_WINDOW` (ACCEPTANCE_WINDOW + DEFAULT_SKEW). This is the one
    value the consumers apply (`freshness_policy()`), the responders advertise
    (`advertised()`, rounded down so it is never wider, VTI-TRN-047), and the
    push engine judges staleness by (`past_max_age`, `refuses`).
    `trust_task::discovery` has the pattern grammar and the 0.1/0.3 response
    builders, so both nodes answer the same way.
  - VTA: serves trust-task-discovery/0.3 next to 0.1, answering each in the
    version it was asked. The window goes at response level, since the VTA
    applies one window to everything it dispatches. The 0.1 frameworkVersion was
    "0.2", a stale copy of the framework crate's default. It is now "0.6",
    the MAJOR.MINOR of the 0.6.0 that 0.3 writes, so one responder no longer
    names two framework releases.
  - VTC: serves trust-task-discovery/0.3 for the first time. It answers
    identified callers only, as the VTA does, and lists the routing table itself
    (DISPATCHED_URIS plus the rooms and git-ns registrations).
  - Registrations: TASK_TRUST_TASK_DISCOVERY_0_3 in vta_sdk::trust_tasks and
    its task list, ReadOnly in retry_safety, the VTA dispatch table and its
    conformance witness (built from the real builder, not a literal), and the
    VTC DISPATCHED_URIS and its declared-URI census.
  - Push engine (VTI-TRN-045): its two staleness predicates now read
    VTI_ACCEPTANCE_WINDOW, the same value the nodes advertise, where before
    they combined two separate constants. It still reads no advertised window.
    A lookup would be a request/reply exchange, and every push is one-way.
    None of the recipients (approvers' devices, wallets, requesters) serves
    discovery. The window only matters when the recipient cannot answer. The
    engine never sees an `expired` refusal, so 0.3's "re-ask after an
    unexpected refusal" would have no trigger. The module docs and
    docs/05-design-notes/retry-and-idempotency.md say so. What remains of the
    spec's divergence F.3 is the producer side only.



### Fixed

- **vta**: Provision mediator ACL during DIDComm enable and update ([#1843](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1843))


## [0.56.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.56.0...vta-sdk-v0.56.1) — 2026-09-28


### Fixed

- **provision-client**: Setup's authorization hint is a scoped grant, with the hand-off when setup rolls over ([#1815](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1815))

Two setup messages pointed operators at a grant that fails or over-grants:

  - The "not authorized on this VTA" diagnostic told the operator to run
    `pnm acl create --did <setup-did> --role admin` — no `--contexts`, which
    makes the setup DID an unrestricted admin, and no expiry or hand-off, so
    the operator had to add those by hand, and a hand-typed time-boxed grant
    without `--handoff` is refused at the last step (VTI-ACL-053). It now
    prints the scoped grant for the context being provisioned:
    `--contexts <ctx> --expires 1h --handoff` when setup rolls the setup DID
    over to a minted admin (VTI-ACL-054), a scoped permanent grant when it
    does not (AdminOnly).
  - The phase-1 guidance under the printed `pnm contexts create … --admin-expires
    1h --admin-handoff` described `--admin-handoff` as something that "lets" the
    hand-off, which reads as optional. It now says to keep it, that setup's
    last step is refused without it, and that it cannot be added afterwards.



## [0.56.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.55.0...vta-sdk-v0.56.0) — 2026-09-27


### Added

- **vta**: Serve vta/services/rollback/1.1, so a rollback carries its drain window ([#1798](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1798))

* chore(deps): take trust-tasks 0.24, affinidi-tdk 0.20 and affinidi-messaging-sdk 0.30



### Changed

- **sdk**: One Trust Task surface — protocol_message_transport is gone ([#1793](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1793))

The SDK sends no bare DIDComm protocol messages any more: every VtaClient
  method is a Trust Task, and VtaClient::rpc went in #1783. The per-surface
  split between Trust Tasks and protocol messages was vestigial, so its
  reporting half goes with it.

  - Remove VtaClient::protocol_message_transport (public API removal).
    SurfaceTransport stays, reported by trust_task_transport().
  - vta-mcp: the status document's transports object drops
    `protocolMessages`; `trustTasks` remains.
  - Drop the protocol_message_transport assertions from
    tests/e2e/tests/tsp_dual_leg.rs, vta-sdk/tests/tsp_dual_leg_live.rs and
    the client unit test.
  - Rewrite the "TSP is selected per surface" rule in CLAUDE.md: there is one
    surface, and a dual-transport client's DIDCommSession stays only as the
    mediator's one socket per DID, carrying TSP receive. The one-socket rule
    is unchanged. tsp-enablement.md §3.3a gains a note that the
    protocol-message surface is gone; tsp.md, the TSP-vs-DIDComm note, the
    SDK's session/client docs and the VTA router's module doc are updated to
    match.

  The passkey-VM REST routes (/did/verification-methods/passkey{,/challenge,
  /{fragment}}) are now declared as the WebAuthn exception to "every remote
  operation is a Trust Task": the browser driving the ceremony (the VTA auth
  portal, examples/vta-auth-demo) holds only the bearer passkey-login issued
  and no DID key to sign a Trust Task. The declaration is a new
  REST_EXCEPTIONS table in vta_service::deprecation, naming each route's
  vta/passkey-vms/* Trust Task twin and the reason. It is machine-checked:
  every_rest_exception_names_a_live_route pins each row to a served route and
  method with no Deprecation header, and a unit test refuses a route listed
  both as an exception and as superseded. The routes, CLAUDE.md and
  docs/02-vta/personal-ai-agents.md name the exception. No behaviour change.



## [0.55.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.54.0...vta-sdk-v0.55.0) — 2026-09-27


### Added

- **vta**: Health, restore status, session revoke and the wrapping key are Trust Tasks ([#1790](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1790))

* feat(vta)!: health, restore status, session revoke and the wrapping key are Trust Tasks

  Four REST routes become spine-dispatched, signed Trust Tasks reachable over
  TSP, DIDComm and HTTPS (`/trust-tasks`), from trust-tasks-rs 0.23.6, and the
  routes are removed rather than deprecated.

  vta/health/details/0.1 (replaces GET /health/details)
  - Public: in `vta_sdk::trust_tasks::PUBLIC_URIS`, so an anonymous HTTPS caller
    (on the unauthenticated limiter) and a DIDComm/TSP sender the ACL does not
    know are answered; request proof optional, response signed.
  - Returns only the fixed non-identifying flags the schema admits: status,
    mediatorUrl/mediatorDid, teeStatus (as vta/attestation/status answers it,
    `sev_snp` spelled `sev-snp`, absent without a provider), sealed,
    storageEncrypted, tspEnabled. The same answer for every asker; never the
    software version or the restore record.

  vta/restore/status/0.1 (the version and restore half of GET /health/details)
  - Administrators of the VTA only (any admin, scoped or not, read from the ACL
    now rather than the token); anyone else is `permissionDenied` before any
    restore state is read. Request proof required, response signed.
  - Answers `version`, `restored`, and the VTI-VTA-051 `restore` record from
    `keys ▸ restore:provenance` exactly when restored. The SDK refuses a reply in
    which the two disagree. `pnm health` gains a Deployment section showing both
    tasks' answers.

  auth/revoke-session/0.2 (replaces GET /auth/sessions, DELETE
  /auth/sessions/{id}, DELETE /auth/sessions?did=)
  - Adds the `subject` form and implements `all: true` (0.1 refused it). A caller
    may end another subject's sessions exactly when it could remove that
    subject's ACL entry (VTI-SES-043, VTI-ACL-050, `may_manage_subject`); outside
    that, `permissionDenied`, decided before the subject's sessions are read and
    identical whether or not the subject exists. A named session outside the
    caller's authority is answered as a missing one (`revokedCount: 0`).
  - The payload is checked against its schema and the one-form rule is enforced
    in the handler on the validated JSON, not left to the generated type: two
    forms, none, or `all: false` are `malformedRequest`.
  - Every revocation and refusal is audited with caller and subject; `reason`
    goes to the audit detail.
  - 0.1 is no longer served (every 0.1 payload is a valid 0.2 payload);
    vta-mobile-core's builders move to 0.2. The hand-written
    `RevokeSessionRequest`/`RevokeSessionResponse` are deleted in favour of the
    generated types. Listing another subject's sessions has no replacement: no
    published task enumerates them.

  keys/import-wrapping-key/0.1 (replaces GET /keys/import/wrapping-key)
  - The wrapping key is now an Ed25519 keypair returned as a `did:key`, with
    `keyId` and `expiresAt`; only its X25519 counterpart is kept, in memory,
    single-use, 60 seconds. Admin only, as keys/import. Response signed.
  - `VtaClient::get_wrapping_key` returns the generated response and always
    verifies the reply's proof (a client with no identity is refused, and
    `trusting_unsigned_replies` does not apply to this task). `pnm keys import`
    seals to the did:key's X25519. The sealed path over HTTPS works through the
    task; the cleartext carrier stays refused there.

- **cnm,vtc-client**: Send cnm git Trust Tasks over TSP, DIDComm or HTTPS ([#1778](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1778))

Every signed `cnm git` command now reaches the VTC over TSP when it
  advertises it, else DIDComm, else as a signed document over HTTPS, through
  one shared connect helper (`vtc::connect_for_tasks`, which `cnm backup`'s
  end-to-end connect now also uses). The global `--transport` flag pins a
  transport; the session is closed on every path out.

  vtc-client's git-ns calls go over the session when the client holds one.
  The document is signed and bound to its sender the same way on every
  transport: over a session the key must be the session's own DID, and a key
  naming another DID is refused before anything is sent. A session refusal
  comes back as `VtcError::Refused` carrying the trust-task-error document,
  so `task_error` and `step_up_request` read the code and details alike on
  every transport (VTI-OPS-021/093).

  vta-sdk gains `VtaClient::dispatch_trust_task_document`, which answers the
  whole reply document (refusals included) rather than its payload.

  The admin listings (namespace list, repos, view --admin, break-glass-list)
  are console projections with no git-ns Trust Task and stay HTTPS admin reads.

- **webvh**: Reach the DID hosting service with Trust Tasks only ([#1789](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1789))

* feat(webvh)!: reach the DID hosting service with Trust Tasks only

  Stage 2b of the webvh-service Trust Tasks plan (trust-tasks #661). The
  VTA's REST client to the hosting service and WebvhTransport::Rest are
  removed; one client, vta-service/src/webvh_host.rs, makes every call as a
  Trust Task typed with the generated did-management bindings, over the
  transport the seam picks (TSP > DIDComm > HTTPS POST {base}/trust-tasks).

  - The HTTPS base defaults to {WebVHHosting origin}/api, where the hosting
    service serves its binding; https:// only, or http:// to loopback.
  - Every reply must carry the host's proof (SignedByRecipient), thread to
    the request, be addressed to this VTA and have the asked-for type.
    Refusals are read from trust-task-error documents by spec code;
    did/problem-report is no longer read.
  - servers/domains reads me/domains; reconcile and retire-orphan read the
    paged did/list {records, total} and now work over Trust Tasks. A listing
    that disagrees with its total is refused.
  - The DID-auth handshake, the server-auth token cache, WebvhAuthLocks and
    the WebVHHostingService alias are gone. vta-webvh is the store only.

  The test hosting service is now a Trust-Task host that refuses unsigned
  requests and signs its answers; a forged answer is refused.

- **cli**: Make pnm usable from a script ([#1753](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1753))

* feat(cli)!: pipe gets json, terminal gets table

- **attestation**: The TEE attestation reads are public Trust Tasks, over any transport ([#1776](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1776))

* feat(attestation)!: the TEE attestation reads are public Trust Tasks, over any transport

  A TEE VTA answered three attestation reads only as unauthenticated REST routes
  (`GET /attestation/status`, `GET`/`POST /attestation/report`,
  `POST /attestation/config-report`), plus a bare DIDComm protocol arm that
  nothing sent to. Under the rule that every remote API is a spec-first,
  spine-dispatched Trust Task reachable over TSP, DIDComm and HTTPS, they are now
  `vta/attestation/{status,report,config-report}/0.1` (trustoverip/
  dtgwg-trust-tasks-tf#654, trust-tasks-rs 0.23.2), dispatched on the spine.

  Public tasks
  - `vta_sdk::trust_tasks::PUBLIC_URIS` names the tasks a caller may send with no
    identity: no session, no ACL entry, no request proof. A verifier asks before
    it trusts the VTA; the nonce bound into the evidence is what makes a report
    its own, and every response is the VTA's signed operational document.
  - HTTPS: `/trust-tasks` takes an optional credential. An anonymous caller may
    send only a public task (anything else is 401), capped at 64 KB, and those
    requests are charged to the unauthenticated limiter — which charges only
    requests presenting no credential, decided by the extractor's own rule
    (`vti_common::auth::extractor::presents_credential`), so a junk header cannot
    move a request between the two classes.
  - DIDComm/TSP: a sender the ACL does not know gets a zero-authority claim for a
    public task, and `bind_document_to_sender` accepts it unsigned — the spec
    makes the request proof OPTIONAL and HTTPS accepts it unsigned, so refusing it
    here would make the requirement depend on the transport (VTI-OPS-021). An
    attached proof is still verified and bound.
  - A census (`every_public_task_is_proof_optional_and_read_only`) fails if a task
    whose spec requires a proof, or whose dispatch class changes state, discloses
    a secret or acts as its subject, is ever added to `PUBLIC_URIS`.

  Behaviour
  - `report` and `config-report` require a 32-byte verifier nonce; the cached,
    nonce-less report is not carried over — evidence nobody asked for is evidence
    anybody can replay.
  - Failures carry the specs' declared codes: `notAttested` (no provider),
    `noConfigSnapshot` (only the enclave front-end captures one),
    `evidenceUnavailable` (the platform refused a quote).
  - The VTA still requires `issuedAt` on every document (bounding its replay
    record), stricter than the spec; the deploy README examples send it.

  Removed (breaking)
  - The REST routes above and the DIDComm `firstperson.network/vta/1.0/
    attestation/*` arms, with their SDK constants; `TASK_ATTESTATION_{STATUS,
    REPORT}_1_0` become `TASK_ATTESTATION_{STATUS,REPORT,CONFIG_REPORT}_0_1` and
    leave `REST_ROUTED_URIS`.
  - The `TeeAttestation` DID-document service, which pointed at the REST route
    (user decision: removed, not re-pointed). `tee.embed_in_did` and
    `VTA_TEE_EMBED_IN_DID` are **refused** at config load as retired, naming the
    replacement, rather than silently ignored. The shipped Nitro configs drop the
    key; the deploy scripts' health hints point at `/health`.

- **vta-service**: Remove the unused /cache and /acl/swap routes ([#1786](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1786))

* feat(vta-service)!: remove the unused /cache and /acl/swap routes

  Two REST routes with no client left, removed under the rule that every remote
  API is a transport-agnostic Trust Task.

  - `GET|PUT|DELETE /cache/{key}`: a per-DID key-value store nothing in the
    workspace, the CLIs or the browser clients called, and with no Trust Task.
    The route, `operations::cache`, `AppState::cache_ks` and the `cache`
    keyspace go with it (it was never backed up; no restore reads it).
  - `POST /acl/swap`: self-service key rotation is `acl/swap-key/0.1`, which
    the SDK already sends on every transport (`swap_acl_for`).

- **sdk**: Remove the last legacy backup and webvh surfaces; realign-keys is a Trust Task ([#1783](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1783))

* feat!: remove the last legacy backup and webvh surfaces; realign-keys is a Trust Task

  Every remote API is a spine-dispatched Trust Task over TSP, DIDComm and
  HTTPS. What was left off the spine on these two surfaces was deprecated,
  and most of it could no longer succeed anywhere. Test deployments carry no
  compat, so it is deleted rather than refused.

  Backup
  - SDK `backup_export`, `backup_import`, `backup_import_with` (deprecated
    since 0.21.3 / 0.49.0), the `backup-management/1.0` message constants, and
    `ExportRequest` / `ImportRequest`.
  - `pnm backup {export,import} --use-rest-legacy`. It could not work on any
    transport: the VTA answered 403 over REST (VTI-VTA-003), and the SDK's
    `rpc` refuses DIDComm and TSP. Its doc said "works only over DIDComm".
  - The VTA's `POST /backup/{export,import}` and the VTC's
    `POST /v1/backup/{export,import}`, which only ever answered 403. A backup
    is the `vta/backup/*` (VTA) or `vtc/backup/export` + `backup/*` (VTC) Trust
    Tasks, over an end-to-end transport only; that policy is unchanged.

  webvh
  - SDK `update_did_webvh` / `rotate_did_webvh_keys` (the `(context, scid)`
    forms, deprecated since 0.20.32) and their message constants. The by-DID
    `update_did_webvh_by_did` / `rotate_did_webvh_keys_by_did` are the only
    forms.
  - The VTA's `POST /contexts/{ctx}/dids/{scid}/{update,rotate-keys}` and
    `POST /webvh/dids/{did}/realign-keys`.
  - `realign_did_webvh_keys` was REST-only "deliberately". The reason was out of
    date: the VTA already dispatched `webvh/dids/realign-keys/1.0`. The SDK now
    sends the task, so `pnm did-mgmt dids realign-keys` works over TSP and
    DIDComm too.

  Tests
  - The REST behaviour tests for update and rotate (metadata-only update,
    document update, rotate, unknown DID, invalid document) are ported to
    `/trust-tasks`. The removed routes are held gone.
  - The webvh REST-parity consent test is dropped. The Trust Task consent path
    it compared against is covered by the rest of `delegated_consent_e2e`.
  - `mock_vta` drives the by-DID update.

- Provision-integration is one Trust Task over TSP, DIDComm or HTTPS ([#1785](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1785))
- **services**: Service management is Trust Tasks only, over any transport ([#1782](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1782))

* feat(services)!: service management is Trust Tasks only, over any transport

  `pnm services …` (and every SDK caller) reached the VTA's service management
  through bespoke REST routes — twenty `/services/*` plus `/mediators/*` — via
  `VtaClient::rpc`, whose DIDComm and TSP arms answered `UnsupportedTransport`.
  So the whole surface worked only over REST, although the VTA already served the
  `vta/services/*` Trust Tasks. Under the rule that every remote API is a
  spine-dispatched Trust Task reachable over TSP, DIDComm and HTTPS, the SDK now
  dispatches the tasks and the REST routes are removed.

  Spec gaps closed first (trustoverip/dtgwg-trust-tasks-tf#656, trust-tasks-rs
  0.23.3):
  - `vta/services/report/0.1` — the mediator-attribution report had no task.
    Operator-only, request proof REQUIRED: it is a contact log of other parties'
    DIDs. Served from the telemetry sink; `since` after `until` is the declared
    `invalidWindow`.
  - `vta/services/update/1.1` — adds `drainTtlSecs` for the mediated transports.
    The REST route and `pnm services didcomm update --drain-ttl` carried an
    operator-chosen drain; 1.0 could not, so moving to the task would have
    silently dropped it. The handler honours it for DIDComm, raising a value
    below the 1h floor to the floor over a request that arrived through the
    mediator being replaced (the spec's MUST), refuses it for rest/webauthn, and
    reports no `drainUntil` for tsp — this VTA has one mediator connection, which
    a TSP update does not tear down, so there is nothing to drain.

  SDK
  - Every `services` method keeps its signature and return type, builds the spec
    payload, dispatches over `rpc_tt`, and maps the generated response back.
    `enable_didcomm` is no longer REST-only: a REST-only VTA receives it over
    HTTPS on `/trust-tasks`. `didcomm_status` is `services/get`; the live
    websocket state is not published state (`GET /health/details` has it).
  - The producer census (`producer_payload_conformance`) now drives every
    services method through the loopback and validates each payload against the
    published schema; the wiremock REST-shape tests are gone with the routes.

  Removed (breaking)
  - `/services/*`, `/mediators/report`, `/mediators/drain/cancel` and their
    deprecation-registry entries; the REST-auth tests for them (the same
    super-admin gates are on the task handlers).
  - Responses lose two cosmetic fields the task does not carry (the mediator
    endpoint on enable/update); the CLI already printed them only when present.

  VTC
  - 0.23.3 publishes a generated `acl/revoke/0.1`, so the VTC's hand-written
    `RevokeRequest` / `AclRevokeResponse` (which the generated-wire-types census
    now names) are replaced by the generated payload on the spine and the
    generated response, wrapped as `vta_sdk::openapi::AclRevoke01Response`, on
    both the spine and `DELETE /v1/acl/{did}`. Behaviour is unchanged — the
    declared `subjectNotPresent` / `lastAuthorityProtected` codes and the session
    end on full removal. The console's `openapi.json` / `wire.ts` are regenerated
    for the schema's new name.

  Not closed here: `vta/services/rollback/1.0` has no drain member, so a DIDComm
  rollback that lands on a drain transition takes the default window; and
  per-transport mediators remain unbuilt, so advertising a TSP mediator the VTA is
  not connected to is still possible.

- **vta-sdk**: Advertise TSPTransport in the push-gateway template ([#1774](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1774))

The push gateway (vti-push-gateway #34) now serves Trust Tasks over
  TSP, DIDComm, and HTTPS, but the push-gateway DID template only ever
  advertised DIDComm — TSP was unreachable for any client discovering the
  gateway from its DID document alone.

  Add an optional SERVICE_TSP null-pruning slot, same mechanism and
  shape vtc-host already uses for its messaging transports: supply the
  whole TSPTransport entry (built by
  vta_sdk::did_templates::tsp_service(mediator_did)) to advertise it
  alongside DIDComm, both naming the same mediator DID, and omit it for
  a gateway minted without one — the slot prunes and the document is
  unchanged from before.



### Fixed

- **sdk**: Holder signing picks its proof purpose, and Trust Task endpoints must be https ([#1791](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1791))

* fix(vault): sign-trust-task picks the proof purpose from the document type

  vault/sign-trust-task signed every document for assertionMethod. Under
  VTI-KEY-022/106 an operational Trust Task is signed for authentication, and
  relying parties that enforce it (the DID hosting control plane since
  affinidi-webvh-service#218) refused every task a proxy-login wallet session
  had the VTA sign.

  The VTA now decides the purpose from the envelope's type alone:
  assertionMethod only for the registry's attestation types
  (auth/step-up/approve-response, task-consent/decision, confirm/response),
  authentication for everything else, including their #response variants and
  a private registry's reuse of those slugs. The requester cannot choose it;
  a type that is not a Type URI is refused as envelopeInvalid.

- **vault**: Sign-trust-task picks the proof purpose from the document type ([#1788](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1788))

* fix(vault): sign-trust-task picks the proof purpose from the document type

  vault/sign-trust-task signed every document for assertionMethod. Under
  VTI-KEY-022/106 an operational Trust Task is signed for authentication, and
  relying parties that enforce it (the DID hosting control plane since
  affinidi-webvh-service#218) refused every task a proxy-login wallet session
  had the VTA sign.

  The VTA now decides the purpose from the envelope's type alone:
  assertionMethod only for the registry's attestation types
  (auth/step-up/approve-response, task-consent/decision, confirm/response),
  authentication for everything else, including their #response variants and
  a private registry's reuse of those slugs. The requester cannot choose it;
  a type that is not a Type URI is refused as envelopeInvalid.

- **auth**: Split a resolver failure from an invalid proof in reply verification (FTL-29595) ([#1748](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1748))

* fix(auth)!: split a resolver failure from an invalid proof in reply verification (FTL-29595)

  The distinction already existed two layers down and was thrown away one layer
  up. affinidi-data-integrity's DataIntegrityError::Resolver(String) is already
  distinct from InvalidSignature, and TrustTaskVmResolver::resolve constructs it
  specifically on a DID-cache resolution failure — but
  verify_trust_task_proof_with collapsed every DataIntegrityError variant into
  one opaque DiProofError::VerifyFailed. A caller verifying a peer's reply
  therefore could not tell "I could not retrieve the verification key" (a
  retrieval failure — the peer's response may be entirely genuine) from "the
  signature does not verify" (an actual bad proof), and reported both as the
  same "proof does not verify" — which invites blind retries against a mutation
  that already committed.

  Adds DiProofError::ResolverFailed(String), rendering byte-identical to
  VerifyFailed on the wire ("proof verification failed"): DiProofError's
  Display is deliberately opaque because most of its ~15 callers are
  unauthenticated inbound routes, where telling a resolver failure apart from a
  bad signature is an oracle (whether a DID resolves at all). Every one of
  those routes still sees the same string; only the two caller-side sites where
  the audience already knows what it asked for now branch on the variant:

  - vta-sdk::client's reply-verification (a client checking its own outbound
    reply)
  - vta-service::operations::outbound's reply-verification (the VTA acting as
    an outbound caller to a peer/room-host)

  Both now report a resolver failure as a retrieval failure with a distinct
  message, instead of folding it into "is unsigned or its proof does not
  verify".

  One exhaustive match over DiProofError existed at vta-service's
  trust_tasks::step_up::verify_did_signed_gate — the one inbound call site with
  any per-variant branching at all, and so the one actual risk in this change.
  Folded the new variant into its existing VerifyFailed arm; no behavior
  change, since that gate is did:key-only and the resolver path never runs
  there.

- **vtc-service**: A community backup travels only over DIDComm or TSP ([#1755](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1755))

* fix(vtc-service)!: a community backup travels only over DIDComm or TSP

  The backup request carries its password, and the backup carries the
  community's signing key bundle. Over REST both exist in plaintext wherever
  TLS terminates.

  - POST /v1/backup/export and /v1/backup/import always answer 403.
  - vtc/backup/export and backup/initiate-export, initiate-import and
    finalize-import are refused on the REST binding, after the super-admin
    check and before any state is serialized, a slot is opened or the
    password is used. The chunks are ciphertext and are unaffected.
  - The export audit row is still written before the envelope is returned,
    and a VTC with no audit trail now refuses to export instead of releasing
    the backup unrecorded.
  - vtc-client export_backup and import_backup use the backup/* chunked
    transfer over a DIDComm or TSP session, verifying every chunk and the
    whole, and refuse without a session.
  - cnm backup connects to the VTC over TSP, or DIDComm when the VTC
    advertises no TSP, and has no REST fallback.

  Implements trustoverip/dtgwg-trust-tasks-tf#646.



## [0.54.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.53.0...vta-sdk-v0.54.0) — 2026-09-26


### Security

- **acl**: No principal widens its own entry, and no grant exceeds its granter (VTI-ACL-052, VTI-ACL-053) ([#1738](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1738))

* security(acl)!: no principal widens its own entry, and no grant exceeds its granter (VTI-ACL-052, VTI-ACL-053)

  A context-scoped admin, such as a companion service's credential
  (`--role admin --contexts vgi-bridge`), could raise its own authority.
  `update_acl` had no self check and no test either way. Tests written
  against main confirm every case below. Adding a foreign context or
  raising the role was already refused. What went through was clearing
  any narrowing on the caller's own entry, and minting a sibling entry
  that carried none of it:

  - Self-update to clear its capability narrowing, drop its key filter,
    or extend its expiry. All three succeeded.
  - A create for another DID it controls, in the same context, with none
    of its own narrowing: full capabilities, no key filter, no expiry.
  - An update that cleared another entry's narrowing past what the caller
    itself held.
  - Self role change (`acl/change-role`).
  - Rotation (`acl/swap-key`) rebuilt the entry field by field. It dropped
    `expires_at`, `allowed_keys`, `approve_scope` and the step-up fields,
    so a one-hour bootstrap grant became permanent. It also dropped
    `created_by`. This violated VTI-CLT-029.
  - An initiator could grant approve authority it did not hold
    (VTI-ACL-042).
  - A context admin could update or delete an entry that also acts in a
    context it does not administer, because overlap was enough.

  VTA (`operations/acl.rs`, the choke point for REST, DIDComm, TSP and the
  Trust Task spine):

  - update and change-role refuse the caller's own entry (VTI-ACL-052).
    Delete already did.
  - create, update and change-role measure the resulting entry against
    the caller's stored entry (`validate_within_caller`, VTI-ACL-053). The
    entry must not exceed the caller's effective capabilities (additive
    ones stay under VTI-ACL-033), key filter, expiry, or confer authority
    (VTI-ACL-042). A caller with no live entry writes nothing.
  - update, change-role and delete require the caller to cover every
    context the entry acts or approves in, not just overlap
    (VTI-ACL-050 as tightened).
  - update re-runs the role and act-scope checks on the patched entry, so
    a role change alone cannot turn "nowhere" into "everywhere".
  - swap-key copies the entry exactly and only moves the subject. It
    refuses an expired entry (VTI-CLT-029).

  VTC (`routes/acl.rs`, `routes/admin/invites.rs`,
  `routes/members/update.rs`):

  - An `acl/grant` rewrite of your own entry is refused. Before, a re-grant
    with no `expiresAt` made a time-boxed admin permanent.
  - `acl/change-role` refuses your own entry in either direction; the
    ceremony already refused self-promotion.
  - `vtc/members/update` refuses a role or label change on your own entry.
  - Rewrite, change-role and revoke (including scoped revoke) require
    full coverage for every role, not only admin targets.
  - A grant cannot outlive the granter's expiry, and a granter with no
    live entry is refused.
  - `vtc/admin/invites/create` requires an unrestricted admin. It writes
    a community-wide admin entry, and a context admin could previously
    invite a DID it controls into one.

- **vta-sdk**: A consent request must be signed under authentication ([#1766](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1766))


## [0.53.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.52.0...vta-sdk-v0.53.0) — 2026-09-26


### Added

- **cnm**: Answer the community's consent requests from the CLI (VTI-APV-014) ([#1759](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1759))

Making or widening an unrestricted administrator at the VTC needs another
  unrestricted administrator's consent (VTI-APV-014), but only a device
  enrolled to handle the task-consent push could answer. An approver with a
  cnm profile had no way to sign a decision.

  `cnm consent {show,approve,deny} <file|->` takes the request the
  requester relays (the refusal body, its `details`, or a bare request
  document), picks the one addressed to this profile, and verifies it. The
  VTC must have signed it, it must be addressed to this approver, and it
  must not have expired. Approving requires typing the requester's match
  code (or `--match-code`); a mismatch sends nothing. The decision is
  signed with the profile's key under assertionMethod and posted to the
  document endpoint.

  The approver's shared half is a new `vta_sdk::task_consent` module:
  `match_code`, `ConsentRequest::verify` returning a
  `VerifiedConsentRequest` (the only type a decision can be built from),
  and `decision`. `vtc-client` gains `decide_task_consent`.

  It also fixes a mismatch between the two screens: the requester prompt
  in `vta_cli_common::consent` printed the whole `zQm…` digest as the
  "code", while approver devices show six hex characters of the decoded
  digest. Both now call `vta_sdk::task_consent::match_code`, and so does
  `vta-mobile-core`, which drops its copy.

  Tested end to end in `unrestricted_admin_consent`: a real VTC-signed
  request verifies through the SDK, is refused when it is addressed to
  someone else, comes from another issuer, or has been tampered with, and
  the decision built from it grants the consent.

- **vtc-service**: Git-ns drift/resolve, namespace/reseat, view 0.2 ([#1703](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1703))

* feat(vtc-service): git-ns drift/resolve, namespace/reseat, view 0.2

  Implements the git-ns tasks added in trust-tasks #625 and #627, on
  trust-tasks-rs 0.22.5.

  - git-ns/drift/resolve 0.1: an owner adopts a forge-side role as the
    git-ns/right/grant it is (same fixed rules, policy, consent class), or
    reverts a forge-side change through the bridge. Items are selected by
    type, account (role items) and observed (required to adopt). Every
    declared code: driftNotFound, notAdoptable, accountNotLinked,
    noMatchingRight, notRevertible, plus the family's codes.
  - git-ns/bridge/job 0.2: sent only for the revert of a roleAdded item
    (projectRoles with removeAccounts), in-line, so a bridge implementing
    only 0.1 is answered notRevertible; every other job stays 0.1.
  - git-ns/namespace/reseat 0.1: a community administrator grants a
    permanent git.ns.admin on a headless namespace to a current member,
    atomically with the headless check; notHeadless otherwise. The audit
    record keeps the statement and how earlier admin records ended.
  - git-ns/view 0.2 (served beside 0.1): the caller's own linked forge
    accounts, narrowed to the resource's forge.
  - git-ns/bridge/event 0.2 (served beside 0.1, same handler): a transfer
    detaches wherever it goes; an event any of whose resources, drift items
    included, lies outside its namespace is refused before anything is
    applied.
  - cnm: `cnm git drift resolve`, `cnm git reseat`; `cnm git view` asks for
    view 0.2. vtc-client gains the matching methods.
  - Default gitNamespace policy: namespace.reseat receives a right;
    drift.revert documented.



### Changed

- **vti-common**: Share the durable Trust Task push engine between nodes ([#1760](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1760))

#1754 gave the VTC a push engine that picks TSP > DIDComm > REST by what the
  recipient's DID document advertises. It records each push durably, queues one
  outbox attempt per transport, settles on delivery evidence and escalates when
  an attempt yields none (VTI-TRN-030, -040, -041, -042). The VTA's own pushes
  (`consent_request::push_one`) are still best-effort TSP followed by DIDComm,
  and to adopt the same model the engine has to live somewhere both nodes can
  reach.

  It moves unchanged to `vti_common::trust_task_push`. The node lends it what is
  its own through a `PushContext`: the records keyspace, the outbox, the
  resolver, its messaging handle and whether it can send TSP. The REST transport
  takes its HTTP client, so each node supplies its foreign-fetch profile.
  `vtc-service::member_push` is now that adapter, and its call sites are
  unchanged.

  The outbox transport ids keep their `member-push-*` values, so attempts queued
  before an upgrade still drain after it. `vti-common`'s `tsp` feature now also
  enables `affinidi-tdk/tsp` and `vta-sdk/tsp` for the TSP transport. That
  exposed two items in `vta-sdk` gated on `tsp` but used only with `client`,
  which are now gated on both.

  The VTA moving onto the engine is a follow-up.



### Fixed

- **vta-service**: Close the key-material follow-ups from the export audit ([#1743](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1743))

* fix(vta-service): apply the key-export and sign capability checks on every transport

  The KeyExport capability was checked only by the keys/export-secret
  Trust-Task handler, so GET /keys/{id}/secret and DIDComm get-key-secret
  released private keys to an admin whose entry was narrowed without
  key-export. Capability::Sign was checked nowhere.

  Both checks now live in the operation layer (VTI-VTA-003, VTI-VTA-007):

  - get_key_secret requires key-export before any lookup, refuses a
    hop-by-hop channel (keys/export-secret/0.1 requires a channel
    confidential to the two parties), keeps the internal-key and
    non-exportable refusals, and writes the key.secret_export audit row
    durably before releasing the material, refusing if it cannot.
  - The Trust-Task binding (https, didcomm, tsp) is recorded at the three
    entry points and named in the export's audit channel.
  - vta/contexts/secrets and provision-integration use the same gate.
  - sign_payload requires sign for opaque caller bytes; derive-and-sign
    and derive-and-sign-document require sign.
  - The legacy REST and DIDComm key routes now consult the policy gate
    with the matching Trust-Task URI.
  - The TEE mnemonic export writes a durable audit row before release.

- **vta-service**: Require a document proof bound to the sender on every DIDComm and TSP trust task ([#1739](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1739))


### Security

- **vta-sdk**: Verify a proof's key against its proofPurpose (VTI-KEY-022) ([#1752](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1752))

* security(vta-sdk)!: verify a proof's key against its proofPurpose (VTI-KEY-022)

  A verifier accepted any key the signer's DID document listed under
  verificationMethod, whatever the proof declared it was for. A key published
  only for keyAgreement, or authorised only to authenticate, could make an
  assertionMethod proof.

  vta-sdk adds ProofPurpose, PurposeVmResolver and PurposeBound.
  TrustTaskVmResolver now resolves a method only for one purpose, and only
  when all of these hold:
  - the resolved document is the DID's own;
  - the method is listed under the relationship the purpose names, by
    absolute DID URL, by relative fragment, or embedded. A reference resolves
    only against the top-level verificationMethod set;
  - the method's controller is the DID.

- **vta-service**: Require assertionMethod on an approver's decision ([#1757](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1757))

* fix(vta-service)!: require a document proof bound to the sender on every DIDComm and TSP trust task

  A Trust Task that reaches the VTA or the VTC over an intrinsic-sender
  transport (DIDComm, TSP) is now accepted only when the document carries a
  Data Integrity proof that verifies as its `issuer`, and that issuer is the
  transport-reported sender. The transport's sender alone no longer
  authorizes anything (VTI-OPS-021/093).

- **resolver**: One bounded DID-document cache per node, re-resolved once before a verification fails (VTI-KEY-134) ([#1737](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1737))

* security(resolver)!: one bounded DID-document cache per node, re-resolved once before a verification fails (VTI-KEY-134)

  The VTC ran two DID-document caches: the app resolver built in
  `init_auth`, and a second one the messaging TDK built for itself
  because it was given none. Both used the SDK defaults of a 300 s TTL and
  100 entries. Every DIDComm and TSP message on the mediator socket was
  checked against a cache the REST and Trust Task paths could not see or
  evict. Neither cache was ever refreshed when a verification failed, so
  a peer that rotated was refused as a forger until its entry aged out.

  Bounded TTL (key-roles, dtgwg-vti-spec #42: VTI-KEY-060/062/122/123/134):

  - A new `[did_cache]` section (`vti_common::config::DidCacheConfig`)
    holds `ttl_secs` (default 60, refused outside 1..=300) and `capacity`
    (default 1000). The VTA and the VTC read the same type.
  - The TTL is what bounds how long a key revoked for compromise keeps
    verifying: VTI-KEY-123 allows no overlap, and nothing else notices a
    removal. A new key does not wait on the TTL, because of the refresh
    below. 60 s caps the revocation window at a minute, for one resolution
    per active DID per minute. 300 s, the SDK default and the old
    behaviour, is the ceiling.
  - `vta_sdk::resolver::build_verifier_did_cache_config` builds it, with
    the webvh host policy the VTA already used. The VTC now uses that
    policy too, so the private-host opt-in reaches it as well.

  One cache:

  - The VTC messaging TDK is handed the app resolver.
  - The VTA already shared its resolver. Its fallback when there is no
    app resolver now gets the same bounds, not the SDK defaults.

  Re-resolve once, then fail closed (`vta_sdk::did_refresh`):

  - `resolve_for_vm`: when a cached document does not list the method a
    proof names, re-resolve it fresh once. This covers every Trust Task
    proof on both nodes (`TrustTaskVmResolver`) and the VTC credential/VP
    resolver (`DidVmResolver`).
  - `verify_trust_task_proof_with`: when verification fails and the
    signer's document came from the cache, evict it and verify once more.
    This covers a key id kept with its material replaced.
  - `unpack_refreshing_sender`: when an authcrypt unpack fails, evict the
    sender named in the protected header (`skid`) and retry once. It is
    used on the REST DIDComm auth and refresh paths of both nodes.
  - Each forced refresh is rate-limited per DID (5 s, with at most 4096
    DIDs tracked). A failing proof is something anyone can send, and
    without the limit each one would make this node fetch a third party's
    document.

- **vta**: Key custody — seed and key material only through audited, scope-checked doors (FTL-29904) ([#1715](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1715))

Every key the VTA holds is a pure function of the master seed and a BIP-32
  path, so choosing a path is holding a key. FTL-29904 reported that a
  context-scoped admin could list and rotate the instance-wide seed; the review
  found the same mistake, a gate asking about the caller's role or context and
  never about the path or key it named, in five more places:

  - seeds list/rotate: gated on the admin role on REST, Trust Task AND DIDComm
    (the report named two transports). Now super-admin, enforced once in the
    operation so all three share one audited refusal (VTI-ACL-022, VTI-ACL-092).
  - keys/create accepted any derivationPath and recorded the key under the
    caller's own context, so keys/export-secret released it: another tenant's
    key or the VTA's own did:webvh update key. Only a super-admin may choose a
    path, and the path must belong to the record's context (VTI-KEY-030/032).
  - keys/derive-and-sign(-document) signed as any path for any admin. Now
    super-admin only and confined to the delegated-identity subtree m/26'/9';
    every signature is audited with a digest of what was signed (VTI-VTA-006).
  - vault/sign-trust-task and vault/proxy-login loaded the entry's signingKeyId
    under InternalAuthority with no scope check, so an entry naming
    {vta_did}#key-0 made the VTA sign as itself (reachable by `initiator`). The
    key must now be in the entry's context subtree, at use and at upsert.
  - credentials/issue and credentials/revoke (VTA-signed VCs over caller-chosen
    claims) required only the admin role. Now super-admin.
  - vault/credentials/receive could bind an mdoc to a context-less key without
    super-admin.

- **workspace**: No type derives Debug over secret material ([#1711](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1711))

A derived `Debug` prints every field, so on a type holding a private key, a
  seed or mnemonic, a bearer or refresh token or a password it puts the secret
  into anything that formats the value — a `tracing` field, an `unwrap` or
  `expect` on an enclosing type, a test failure, a panic message. About 55 types
  across twelve crates did exactly that. It surfaced when `vtc-client` began
  holding an operator's key in a `HolderKey`, whose derived `Debug` printed it.

  Each now has a hand-written `Debug` that reports the secret as `<redacted>` —
  presence kept visible for an `Option` — and prints every other field as
  before, the idiom the workspace already used where someone had thought of it.
  Among them: `HolderKey`, `Session`, `ClientIdentity`, `CredentialBundle`,
  `SecretEntry`, `AgentConfig`, `AgentConnect`, `AuthResult`, the key-import and
  seed-rotation requests (mnemonic), `SeedRecord`, `MnemonicExportResponse`,
  `SecretsConfig` (seed, Vault token, AppRole secret id), `VaultSecret`, its
  `CustomField` values and secure notes, `TotpSeed`, the VTC install flow's
  ephemeral signing keys, setup tokens and install JWT, the VTC backup's signing
  bundle and password, mobile-core's X25519 and Ed25519 private keys, auth tokens
  and push tokens (including the Web Push auth secret), and vta-mcp's
  `--agent-key`/`--holder-key`/`--agent-secrets`.

  `Zeroizing<T>` is not a redaction — its `Debug` prints the inner value — so the
  fields wrapped in it were redacted too.

  `vta-sdk/tests/secret_debug_census.rs` keeps the class closed. It parses every
  workspace crate with `syn` and fails on a `#[derive(Debug)]` struct or enum
  whose field has a secret-sounding name (`*_key`, `*token*`, `*secret*`,
  `seed*`, `password`, `mnemonic`, `jwt`, and `secret_id` despite its `_id`)
  and a raw type (`String`, bytes, `Zeroizing<_>`, optionally in an `Option` or
  behind a reference). A field whose type is another workspace type inherits that
  type's `Debug`, which is checked where it is defined. What the name rule
  catches and is not a secret — a claim-type vocabulary token, a webvh path
  called `mnemonic`, the name of an entry in a secret store — is on a
  shrink-only list with what the field holds, and the census also refuses a
  stale entry and a walk that has stopped finding types.

  Not an API change: every type still implements `Debug`; only what it prints
  differs, and no test asserted on the old output.



## [0.52.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.51.0...vta-sdk-v0.52.0) — 2026-09-24


### Chore

- **deps**: Messaging-sdk 0.27.1 + trust-tasks-rs 0.22.3; answer a mutual TSP cancel the SDK could not (Keyring VTI-38) ([#1693](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1693))

Raises the floors on top of #1690's 0.22.1 / 0.27.0 move: trust-tasks-rs and
  -proof to 0.22.3 (the git-ns family, enabled by all-specs; the rest of the
  trust-tasks-* line resolves to 0.22.3 too), affinidi-messaging-sdk to 0.27.1.
  The graph holds exactly one copy of each.

  `affinidi-messaging-sdk` becomes a workspace dependency (floor 0.27.1) in
  place of five hand-kept per-crate literals.

  SDK 0.27.1 answers a peer's §7.3 cancellation of a mutual relationship
  itself, and `reply_expected` now means "the answer is still owed", which is
  true only when that send failed. The VTA's and VTC's `handle_tsp_control`
  retried with `cancel_relationship`, which refuses `SendCancel` out of `None`
  (the relationship is already forgotten). That is the exact VTI-38 failure.
  They now use `TspOps::answer_cancellation`.



## [0.51.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.50.0...vta-sdk-v0.51.0) — 2026-09-23


### Added

- **persona**: Worlds on the wire, and a narrow read of one attribute ([#1690](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1690))

Takes trust-tasks-rs 0.22, which has been unreachable since 0.21.21:
  affinidi-messaging-sdk required ^0.21.20 and `MediatorAcl` crosses that
  SDK's API, so a graph holding both versions failed to compile rather than
  merely carrying a duplicate. affinidi/affinidi-tdk-rs#885 moved the
  messaging crates; this takes the line they are now on. One
  `trust-tasks-rs`, one `affinidi-messaging-sdk`, one `affinidi-tdk`.

  **Worlds.** `persona/facet/*` is `persona/world/*`, `facetId` is
  `worldId`, and `correlation/analyze` takes a 1.1 for its three renamed
  members. `face` and `facet` shared a stem while naming different things —
  a projection of the pool, and an arrangement of those projections — and
  every UI had already resolved it by saying "world" on screen, which left
  the collision live for anyone reading both.

  The retired spellings stay routable for a release and answer in their own
  words: `facetId` for `worldId`, `facets` for `worlds`, `crossesFacets`
  for `crossesWorlds`. A document already issued against one still
  validates, and refusing it would break a caller for a rename that costs
  it nothing. The whole alias is marked for deletion in one commit.

  **`persona/attribute/get`.** Reading one value meant
  `persona/attribute/list` with a type prefix, filtered by the caller — so
  revealing one email address decrypted every email address the holder has,
  and the audit row recorded a listing of the pool rather than a decision
  about one fact. `PersonaStore::get_attribute` applies exactly what a
  listing applies: visibility, retention, credential re-derivation.
  `versionPurged` is distinct from `notFound` because the attribute is
  still there, and `retainedVersions` lets a holder see what purging would
  take away rather than deciding blind.

  Two latent defects, both found by the new tests:

  - `correlation/analyze/1.0` was already answering with 1.1's member
    names. Nothing noticed because 1.1 did not exist.
  - A world with no faces and no attributes serialised without `faceIds`
    and `attributeIds`, which its own response schema requires, so listing
    an empty one returned a 500. `skip_serializing_if` on a required
    member; no test had made an empty one.

  The `pf:` storage prefix is unchanged — it is an opaque key prefix, not
  the noun, and renaming it would orphan every world already stored.



## [0.50.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.49.0...vta-sdk-v0.50.0) — 2026-09-23


### Added

- **vtc**: A by-DID vetter status lookup ([#1671](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1671))

The vetter listing omits a vetter with no published profile and one whose
  grant was revoked in exactly the same way: both are simply absent. An
  applicant whose vetter went quiet could not tell which had happened, and a
  vetter could not check their own standing at all (Keyring VTI-Q3, #1651).

  `vtc/vetting/vetters/show/0.1` answers by DID with `live`, `revoked`,
  `expired` or `none`, the grant's id, the timestamp that ended or will end it,
  and — for a live grant — whether the vetter is listed. That last member is
  what separates "unlisted by choice" from "not a vetter".

  Served over `/v1/trust-tasks`, DIDComm and TSP for applicants and members,
  and as `POST /v1/vetting/vetters/show` for the console. `vtc-client` gains
  `show_vetter`.

  The live case goes through the same `live_grant` lookup the listing and every
  grant check use, so "live here" cannot drift from "live there". Where a grant
  is both revoked and expired the answer is `revoked`: the community
  withdrawing trust and a grant lapsing are different statements, and a vetter
  told `expired` would reasonably ask for a renewal.

  `CheckShape` on the response enforces what one object's schema cannot — which
  members belong to which status. A response saying `revoked` while carrying
  `validUntil` and no `revokedAt` reads as an expiry to a client branching on
  members rather than status.

  Requires trust-tasks-rs 0.21.21, which publishes the spec merged as
  trustoverip/dtgwg-trust-tasks-tf#603.

- **cli**: Pnm reaches worlds and the claim-type registry ([#1663](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1663))

`persona/facet/{put,list,delete}` and `persona/claim-types/list` had no
  method on `VtaClient` at all, so `pnm` could not reach them even though
  both graphical clients do. The SDK gains the four, built from the
  generated specification types rather than hand-written bodies, and
  decoding their responses into the generated `Response` — a shape the
  specification does not describe is then an error at the call rather than
  a `None` three screens later.

  `pnm persona world {list,put,delete}` and `pnm persona claim-types`
  follow. Both id lists on a put replace: the specification is explicit
  that a member whose absence meant "keep" would make emptying a world
  impossible, so the CLI passes them through as given and says so.

  The colour is a ValueEnum whose mapping to the specification's tokens is
  written out rather than derived, pinned from both sides — `pnm-cli` does
  not depend on the generated types and `vta-cli-common` does not know the
  CLI's enum, so the pair of tests is what holds the wire value end to end.



### Fixed

- Use shared_tdk_config for unified DID resolution ([#1661](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1661))


### Security

- **persona**: The correlation answer on a local write is the holder's ([#1676](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1676))

Two defects in one task, found while writing a test for the first.

  **The oracle.** `persona/local/profile/put` is context-scoped, and its
  response carried `correlation.matchesPoolValue` — a yes/no on "does the
  holder hold this exact value anywhere", computed from the agent-wide
  index. A caller that can write is a caller that can guess, so any
  application authorized in one context had an unbounded oracle over the
  whole pool: one guess per write, each answer confirming or eliminating
  one. No value crosses the boundary and none needs to — for a name, an
  address or a date of birth, confirmation is disclosure.

  The member is now told only to a caller that passes the holder test, and
  omitted rather than softened: a coarser signal is still an oracle, only a
  slower one. The holder still learns it, through the audit row (which
  records it whoever asked) and `persona/correlation/analyze`. Conditional
  by the specification too, as of dtgwg-trust-tasks-tf#609.

  **The unsendable payload.** Writing that test showed the agent refusing
  its own SDK's request: `LocalProfileEntry` reused the pool's
  `InlineValue`, whose `provenance` is required, and the schema has no such
  member for a context-local entry and sets `additionalProperties: false`.
  So every local-profile write this SDK could build was rejected —
  `persona_local_profile_put` could not express a conforming payload at
  all. `LocalInlineValue` is that type without the member, which is the
  boundary rather than an omission: a credentialBacked provenance names a
  credentialId and a claimPath, and a context has nowhere to put either.

  The rule against hand-writing a payload type for a task that has a
  generated module exists for exactly this; the generated type never had
  the member.



## [0.49.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.48.0...vta-sdk-v0.49.0) — 2026-09-22


### Added

- **backup**: A backup is the whole agent, and restores between plain, hardened and TEE VTAs ([#1655](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1655))

A backup now carries every row of every keyspace in vta_keyspaces::BACKED_UP
  (format vta-backup-v2) and restores into a plain, hardened or Nitro-enclave
  VTA from any of them. VTI-VTA-001, VTI-VTA-050, VTI-VTA-051, VTI-KEY-033.

- **persona**: Wear a face here without naming a persona DID ([#1654](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1654))

Implements trustoverip/dtgwg-trust-tasks-tf#589 (design note
  persona-context-first.md §9.7).

  binding/set takes an omitted `personaDid`, and profile/compose takes
  `wear: true`: the agent uses the persona the holder already uses in the
  context — the one DID with a binding record there, current or cleared —
  and names it in the response. None is refused (`noPersonaHere`),
  several are refused (`personaAmbiguous`, naming them), and compose
  refuses `wear` beside a `personaDid` (`wearAndPersona`). Neither task
  mints a persona: a DID has a lifecycle of its own, and a write that could
  half-create one would leave a published identity nobody holds.

- **vtc**: Deliver an invitation to the DID it admits — pushed as an offer, or as a QR ([#1648](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1648))

Keyring VTI-21 and VTI-32. `vtc/invitations/issue` returned the signed
  invitation to the inviter once and nothing carried it further, and the
  credential was too large for a QR code (the console said so).

  `vtc/invitations/deliver/0.1` (`POST /v1/invitations/deliver`, inviter
  roles) records a single-use OID4VCI offer for the invitation, bound to the
  invited DID and withdrawing any earlier one, then either sends it to that
  DID as a `credential-exchange/offer` over DIDComm (`message`; `noRoute`,
  422, when the DID advertises no DIDComm service) or returns it (`offer`).
  The offer names the credential rather than containing it, so it fits a QR
  code as an `openid-credential-offer://` link.

  The invitation is released only through `credential-exchange/request` with
  a key-binding proof by the invited DID's key, so a photographed code admits
  no one else. Two things that required:

  - Key-binding proofs now verify for a holder of any DID method: the `kid`
    resolves through the community's DID resolver (`DidVmResolver`), where
    the verifier refused anything but a `did:key`. `redeem` and
    `issue_on_request` take the resolver.
  - `POST /v1/credential-exchange/request` redeems over HTTPS, for an invitee
    with no messaging service. Unauthenticated, on the rate-limited unauth
    chain: the proof is the authority. It answers with the
    `credential-exchange/issue` payload a messaging binding sends on-thread.

  The signed invitation is kept on its registry row so it can be delivered
  later (never listed). Invitations issued before this cannot be delivered
  and say to reissue. The admin console gets Send and QR-offer buttons on
  each live invitation. AuditEvent::InvitationDelivered.



## [0.48.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.47.0...vta-sdk-v0.48.0) — 2026-09-22


### Added

- **persona**: Derived provenance, and endorsements as inventory ([#1639](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1639))

* feat(persona)!: derived provenance, and endorsements as inventory

  Implements trustoverip/dtgwg-trust-tasks-tf#582 (design note
  docs/05-design-notes/persona-context-first.md §5.7).

- **persona**: Where a face may be worn, where it is, and what it has done ([#1635](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1635))

Implements trustoverip/dtgwg-trust-tasks-tf#577 (design note
  docs/05-design-notes/persona-context-first.md §5.4, §9.6).

  Face reach. A pool face carries `reach` — FaceReach::Anywhere (default)
  or Only { context_ids } — an enum rather than a context list, so
  unrestricted and nowhere cannot be confused (#746/#769/#770).
  binding/set refuses a face outside its reach (`outsideReach`);
  profile/put refuses to narrow it past a context the face is worn in
  (`boundOutsideReach`, naming them). An omitted reach on profile/put keeps
  the face's current one: a client written before reach existed must not
  lift a restriction by saving an edit.

  persona/profile/usage — where a face is worn now, each binding's
  `until`, and the reach beside them.

  persona/profile/timeline — one face's history, oldest first: composed,
  worn, unworn, expired, disclosed, valueChanged, promoted, retired,
  reinstated. A binding taken off left no trace, so each face now has an
  append-only event log (`pft:`, agent-scoped, ULID-keyed so recording
  never takes the write lock), written after the change it describes and
  never failing it; the timeline joins it with the disclosure records. A
  face from before the log reports its composition from createdAt. A
  promoted face keeps its log; a deleted one loses it. FaceEvent has no
  member a value or label could go in, and a test holds that none reaches
  the wire.

  profile/compose takes `until` (`untilNotFuture`).

  `pnm persona profile usage|timeline`, `put --reach-only/--reach-anywhere`,
  `compose --until`. Takes trust-tasks-rs 0.21.14.

- **vtc**: A self-hosted community installs its own DID log over did-management/did/register ([#1632](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1632))

Keyring VTI-35. A community whose DID is `did:webvh:<scid>:<host>` serves
  its own did.jsonl, but the VTA holds the keys that extend it and cannot
  reach the community's copy, and the VTC keeps no VTA credential after
  setup. So an entry the VTA appends later — a TSP transport added to the
  community's services, a key rotated — had no way to the community except
  an operator copying the file by hand. (A community on a DID host needs
  none of this: the VTA publishes each entry to the host itself.)

  The VTC now answers `did-management/did/register/0.1` — the task a DID
  owner sends a DID host, where a second register with a longer log is an
  update — for its own DID at the root slot `.well-known`, over
  `POST /v1/admin/did/register` (super-admin). Before serving, it verifies
  the whole log (every entry's proof under the update keys in force, SCID,
  hash chain), that it is the community's own DID, and that every served
  entry survives unchanged as a prefix; then swaps the file atomically,
  with no restart. So an administrator's authority covers delivery only: a
  log the key holder did not sign, or one that moves the served log
  backwards, is refused whoever delivers it. The prefix rule is stricter
  than `register` alone and carries a consumer-minted code (SPEC §8.5).

  - `cnm did-log install --file did.jsonl`, fed by `pnm did-mgmt dids
    get-log`. It authenticates to the community directly, with the
    community's DID as the audience (`VtcClient::connect`), not through the
    profile's VTA session, whose audience is the VTA's DID — a VTC refuses
    that. The community DID comes from the log; the URL from its host.
  - `VtcClient::install_did_log`; `MockVtc::start_with` for a test VTC with
    a self-hosted DID; a live test authenticates and installs over HTTP.
  - AuditEvent::CommunityDidLogInstalled.
  - The redeploy hint for a DID the VTA manages but does not serve names
    the new command.

- **vtc**: Serve a member's credential bodies and show them in the admin console ([#1631](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1631))

`GET /v1/members/{did}/credentials`, bound to the now-published
  `vtc/members/credentials/0.1` (trustoverip/dtgwg-trust-tasks-tf#336,
  already in the locked trust-tasks-rs 0.21.11). AdminAuth. It reads the
  four fields #1213 keeps on the member row (`current_vmc`,
  `current_role_vec`, `member_vmc`, `member_vmc_bound`): no new storage and
  no new verification. `memberVmcBound` is the answer recorded at receipt,
  never recomputed.

  The response is the generated `specs::vtc::members::credentials::v0_1`
  type, documented through a new `vta_sdk::openapi::MemberCredentials01Response`
  wrapper. Bodies are carried as stored. `memberVmcReceivedAt` is only sent
  alongside `memberVmc`, because the spec says a maintainer MUST NOT send one
  without the other, and a row from before #1213 has the receipt time but no
  body.

  An unknown member gets a 404 whose body carries the spec's declared code,
  `vtc/members/credentials:notFound`, next to the usual `error` member.
  "Unknown" means what it means for `members/show`: no member row, or no ACL
  row, so a tombstoned member counts. A member who holds nothing gets a 200
  with every document absent and `memberVmcBound: false`, as the spec
  requires.

  The spec says a maintainer SHOULD record that the read happened, so every
  successful read writes a new `MemberCredentialsRead` audit event. The event
  names which documents were disclosed and never includes their contents.
  The audit write happens before the response. `AuditEvent` is
  `#[non_exhaustive]`, so the new variant does not break any consumer.

  A conformance witness checks the task. It builds its response with the
  handler's own `credentials_response`, over a row filled by the real
  `record_issued_credentials` / `record_member_vmc`, so it tests what the
  service sends rather than a hand-typed fixture.

- **persona**: Retire a face, warn before deleting one, and let a binding end on its own ([#1628](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1628))

Implements trustoverip/dtgwg-trust-tasks-tf#570 (design note
  docs/05-design-notes/persona-context-first.md §9.4, §9.5).

  persona/profile/retire and persona/profile/reinstate, for pool and
  context-local faces. Retire marks the face before clearing its bindings,
  so an interrupted retire leaves a face that cannot be newly worn and a
  repeat finishes the clearing; the cleared bindings come back in
  `unbound`. binding/set and local/binding/set refuse a retired face
  (`profileRetired`), profile/list leaves retired faces out unless
  `includeRetired`. Reinstate binds nothing. Profile gains `status` and
  `retiredAt`.

  Binding `until` on binding/set and local/binding/set, returned by
  binding/get and binding/list; `untilNotFuture` refuses one in the past or
  on a cleared binding. A lapsed binding reads as cleared at once — every
  binding read decodes through BindingRecord::into_read, and present
  refuses a preview whose persona no longer wears a face — whether or not
  the sweeper has run. The storage-thread sweeper (expire_bindings,
  audited as persona.binding.expire) makes the clear durable and retires a
  face the expiry left worn nowhere; never one still worn elsewhere, and
  never deletes.

  profile/get and profile/delete return `disclosedTo` {partyCount,
  contextCount}; `pnm persona profile delete` says "deleting does not
  un-tell them". Disclosure records now carry the face they were made
  through; an older record is attributed through its binding where that
  still wears the face.

  `pnm persona profile retire|reinstate`, `list --include-retired`,
  `binding set --until`, `local binding set --until`. Retire is
  Destructive for the MCP guard (it withdraws access everywhere at once),
  reinstate Mutating; both RetrySafe.

  Takes trust-tasks-rs 0.21.12.

- **persona**: Compose a face where it is asked for, and promote a local value ([#1623](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1623))

* feat(persona)!: compose a face where it is asked for, and promote a local value

  Implements persona/profile/compose/1.0 and persona/attribute/promote/1.0
  (trustoverip/dtgwg-trust-tasks-tf#569; design note
  docs/05-design-notes/persona-context-first.md §2.1, §5.3).

  compose — a face for one context, from values typed now and attributes
  already held, optionally worn there in the same act. Local by default: a
  typed value is carried inline and enters no pool unless the claim says
  `share: pool`, when a self-asserted pool attribute holding exactly that
  type and value is referenced, and created only if none exists. Where the
  face lives follows from its claims — all local makes a context-local
  face, anything pooled or held a pool face. Everything is validated before
  anything is written (unresolvedReference, duplicateSlot,
  labelWithoutPersona), and a later failure removes the attributes the
  compose created.

  promote — named entries of a context-local face become pool attributes
  and the face moves into the pool with its id, name, order, slots and
  wearers unchanged. One-way. The pool face is written and the bindings
  moved before the local face is removed, so an interrupted promote leaves
  the local face worn and a retry finishes it, reusing what it made.
  versionConflict and entryOutOfRange refuse a stale or out-of-range read.

  Both holder-only (Reach::Holder), classified Keyed for retry, Mutating
  for the MCP guard. `pnm persona profile compose` and `pnm persona
  attribute promote`. The design note records what the built form changed:
  the `profile` noun, no inline findings (analyze with `candidate` is the
  pre-write warning), no facetId, self-asserted-only reuse, and §9.7's
  DID minting left for its own design.



### Fixed

- **cnm**: Vetting, audit and backup authenticate to a VTC with its own DID as audience ([#1637](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1637))

`cnm vetting`, `cnm audit verify` and `cnm backup` could not sign in to a
  VTC. All three took a token from `SessionStore::ensure_authenticated`, whose
  audience is not a parameter: it is always the session's bound *VTA* DID, and
  the DIDComm authenticate envelope it builds is encrypted to that DID's
  key-agreement key. A VTC holds only its own keys, cannot open the envelope,
  and refuses the login. `cnm vetting` then also built its `VtcClient` with the
  VTA's DID as the community's DID. main connected to the VTA first, so without
  `--url` the requests went to the VTA's REST URL too.

  They now authenticate the way `cnm did-log install` does ([#1632](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1632)):
  `VtcClient::connect(base, vtc_did, client_did, key)` with the profile's DID
  and key, and the VTC's DID as the audience. They are exempt from
  `requires_auth`, so no VTA connection is made first.

  Where the VTC's DID comes from: `--vtc-did` (env `CNM_VTC_DID`), else a new
  optional `vtc_did` on the community profile, set with
  `cnm community set-vtc <did>`. The DID is never read from the server (for
  example the VTC's `/health`): it is the audience the sign-in is signed for,
  and a server allowed to name it could name another community's DID and
  relay the signed document there. Discovery runs from DID to URL, as it does
  for a VTA: `--url` if given, otherwise the `VTCRest` service in the DID's
  document, matched on `type` and checked by the same endpoint guard as a
  VTA's advertised REST URL.

  The root cause is a generic "token for this base URL" helper sitting on a
  session bound to one audience. `cnm`'s `auth::ensure_authenticated` wrapper
  is removed, so nothing in `cnm` can reach the VTC through the VTA session
  again, and `SessionStore::ensure_authenticated` now documents that it
  authenticates to the session's VTA only. Nothing else in the workspace
  used `SessionStore` against a VTC.

  When the VTC refuses the sign-in, `cnm` prints the fix with the DID filled
  in: `vtc --config <config.toml> acl add --did <DID> --role admin --label cnm`,
  or Access control, Add entry in the console. A VTC answers every
  authentication failure the same way (VTI-SES-007), so the message names the
  usual cause rather than claiming it.

  Routing these through a live VTC exposed two more faults on the same paths,
  fixed here:
  - `cnm backup export` saved the `{ envelope }` response (the export shape
    since #1059) instead of the envelope, so the file printed `(none)` for
    its source DID and could not be imported. `VtcClient::export_backup`
    returns the envelope, and accepts a pre-#1059 bare one.
  - `cnm audit verify` read the signed-checkpoint result from the top level,
    but #1110 moved it under `ext["org.openvtc"]`. Every report therefore
    looked like it had no checkpoint result, and a truncated log that the
    community key contradicts passed as long as its hash chain did. It reads
    both places now, and fails on any checkpoint status it does not know
    rather than passing it.

  vtc-client gains `audit_verify`, `export_backup`, `import_backup`,
  `REST_SERVICE_TYPE` and `api_base_from_did_document`, plus the three task
  URIs. All are additive.

- **vta**: Contexts/secrets requires KeyExport (VTI-VTA-003) ([#1634](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1634))

`vta/contexts/secrets/1.0` (`get_context_secrets`) released a context DID's
  private keys to any `Application`-role caller in that context. Its only gate
  was the role floor (`require_write`, which also admits `Initiator`) plus the
  context scope. VTI-VTA-003 says an export of derived key material "MUST be
  gated by a capability distinct from the capability to use the key, and MUST
  be audited". The audit was already there; the separate capability was not.
  An `Application` can *use* its context's keys through the signing oracle, and
  under the old gate that also let it *take* them. That is the case the
  requirement exists for: keys that were taken stay with the caller after its
  authority is withdrawn.

  ## The gate

  `get_context_secrets` now requires `Capability::KeyExport`, the same
  capability `keys/export-secret` requires. It reads the caller's **entry**,
  like `ensure_may_mint` ([#1619](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1619)), so a narrowing that removes `key-export` from
  an admin stops the next fetch. With no entry, the role decides. A store error
  refuses the call. The gate replaces the `require_write` role floor. The
  existing `require_context` scope check and the per-key `key.secret_export`
  audit are unchanged.

  `KeyExport` stays exactly as #1619 left it: derived by `admin` alone, and not
  grantable to any other role. So the service that operates a context's DID
  must be an admin **scoped to that context**. Integrations onboarded through
  `provision-integration` already have that grant: the mediator, did-hosting
  and the VTC. They are not affected.

  ## Who is affected

  Any `application` or `initiator` entry that fetches its context's secrets
  through `VtaClient::fetch_did_secrets_bundle` or
  `vta_sdk::integration::startup`. The known one is **room-host**, whose
  enrolment instructions granted `--role application`. After upgrading, such a
  caller gets `permissionDenied`, which the SDK surfaces as
  `VtaError::Forbidden` on REST, DIDComm and TSP. The message names the command
  that fixes it for that caller's entry:

  - an existing non-admin scoped to the context:
    `pnm acl change-role --did <did> --from application --to admin`
    (this keeps the entry's contexts);
  - an entry with no contexts: `pnm acl update <did> --contexts <CONTEXT>`
    first. The fix never suggests promoting an unscoped entry, because that
    would mint a super-admin;
  - an admin narrowed without `key-export`:
    `pnm acl update <did> --capabilities <existing>,key-export`
    (the narrowing is restated, never `--capabilities-all`);
  - no entry: `pnm acl create --did <did> --role admin --contexts <CONTEXT>`.

  ## Also changed

  - room-host's `grant_instructions` and its missing-DID help now grant a
    context-scoped admin (`vta import-did --role admin --context <C>` /
    `pnm acl create --role admin --contexts <C>`).
  - `vti-secrets` gains `OnboardingTicket::admin_import_did_command`. Its module
    docs now separate integrations that only call the VTA (`application`) from
    those that load their DID's keys (context-scoped `admin`).
  - Doc comments on the task constant, the handler, the SDK method and
    `get_context_secrets`. `docs/02-vta/integration-guide.md` gains a
    "Who may fetch a context's secrets" section.

  ## Tests (VTI-VTA-003)

  - The `operations/export.rs` tests that asserted the old loosening are
    rewritten.
  - New tests cover these cases: an Application is refused, an Initiator is
    refused, a context admin gets the bundle, an admin narrowed without
    `key-export` is refused, an admin of another context is refused, an
    unscoped non-admin is told to scope first, and a reader is refused. The
    entitlement-before-existence non-leak test now runs against both gates.
  - A handler-level test checks that the refusal is `permissionDenied` and
    carries the fix command.



## [0.47.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.46.0...vta-sdk-v0.47.0) — 2026-09-21


### Added

- **vtc**: A community can ask an applicant to tell it about themselves ([#1614](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1614))

Implements trustoverip/dtgwg-trust-tasks-tf#543 (trust-tasks-rs 0.21.9),
  design note docs/05-design-notes/persona-context-first.md §5.2. A join
  manifest could ask only for credentials, so a community wanting a
  display name had nothing to put on the "what's required" screen, and
  nothing connected the join ceremony to an applicant's persona.

  - Requested attributes are one community-level row beside the branding
    (`community/requested-attributes`, backed up with it), managed with
    admin GET/PUT /v1/community/requested-attributes (audited:
    CommunityRequestedAttributesUpdated, types added/removed only), and
    published as `requestedAttributes` on join-requests/manifest/0.2.
  - join-requests/submit/0.2 accepts `attributes`. Before anything is
    stored -- before the open-request dedup -- the answers are checked:
    a required type unanswered is attributesMissing, a type the manifest
    does not request is attributesUnrequested (refused, not trimmed), both
    with details.types. Accepted answers are stored on the request and
    returned by show/list as `attributes`. They are self-asserted and are
    never fed to the join policy.
  - Only the Trust Task form carries them: the legacy REST submit's holder
    signature covers a fixed member set that does not include them, so an
    answer there would be unsigned. A community that requires one refuses
    that route with attributesMissing.
  - VtcClient::requested_attributes / set_requested_attributes, and
    `cnm vetting ask show|set --require/--optional/--purpose/--nothing`.
  - vta_sdk::openapi gains JoinManifest02RequestedAttribute, rendered from
    the specification's own schema by JSON pointer (`Name@<pointer>`),
    because the spec declares the item inline; admin-ui openapi.json and
    wire.ts regenerated.



### Fixed

- **sdk**: The vtc-host template advertises the REST base the VTC actually serves ([#1615](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1615))

Keyring finding VTI-15. A VTC's DID document published

      { "type": "VTCRest", "serviceEndpoint": "{URL}" }

  but `vtc-service` serves its API under `/v1`, so every request a client derived
  from the document answered 405. Its sibling `VTCStatusList` has always carried
  `{URL}{STATUS_LIST_PATH}`; `VTCRest` never got the equivalent.

  ## Why we never saw it

  Nothing in this workspace consumes a `VTCRest` entry — `rest_url_from_did_doc`
  looks for `vta-rest`. It exists for third parties, so a wrong value is invisible
  here and costs only the integrator who trusts it. Keyring found it for that
  reason, and it (with VTI-14, fixed in #1601) is why their repository carries its
  own admin client.

  That also corrects our remediation plan, which promised to "accept both forms on
  the resolver side for DIDs already minted". There is no resolver side to make
  tolerant.

  ## The fix

  `REST_PATH`, an optional template variable defaulting to `/v1`, exactly as
  `STATUS_LIST_PATH` already works — so a deployment serving the API elsewhere, or
  at the root (empty string), can say so. The VTC setup wizard already passes
  `URL` as the host base precisely to avoid a double `/v1` in the status-list
  endpoint; its comment now covers both variables.

  ## Already-minted communities

  A VTC's `did.jsonl` is write-once — it cannot re-sign its own log — so this
  fixes new communities only. An existing one needs a VTA-side `dids edit` to
  correct its `VTCRest` entry and a redelivered log. That is an operator action,
  not something code here can do for them.

  ## Tests

  The existing test pinned the bare URL; it now asserts `/v1` and says why, so the
  value is not quietly reverted. A new test covers the override and the empty
  root case, and that an empty `REST_PATH` leaves no trailing slash.

- **trust-tasks**: Name an upstream failure as one, not as an internal error ([#1609](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1609))

A `ServiceError` at 502/504 — a DID-hosting server or other peer that did
  not answer or refused — fell into the catch-all arm and went out as an
  opaque `internalError`. An openvtc join that failed because the hosting
  server's replies were refused by its mediator (`e.p.limits.queue.sender`)
  showed the user "internal error: the consumer could not complete this
  task", pointing at their own VTA.

  It now goes out as `taskFailed` with `details.reason` =
  `upstream_unavailable` and fixed text. The cause (peer, URL, its body)
  stays in the operator's log, as the framework requires. The SDK recovers
  the reason as `VtaError::Server { status: 502 }`, the variant REST
  already produces for the same failure.



## [0.46.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.45.1...vta-sdk-v0.46.0) — 2026-09-21


### Added

- **persona**: Keep a pinned value through an edit, and let the holder purge it ([#1606](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1606))

Implements the retention half of trustoverip/dtgwg-trust-tasks-tf#538
  (design note docs/05-design-notes/persona-context-first.md §9.1).

  A pin ({ref, pinVersion}) is for the counterparty who verified a value
  and must keep being shown it -- after a name change, the bank that has
  not been told yet. The store did not keep the version an edit replaced,
  so a pin resolved stale from the first edit onward: pinning worked only
  until the one event it exists for.

  Retained by reference (new vta-persona `retention` module, `pav:` keys):
  - An edit keeps the version it replaces when a face pins it, and a pin
    is served from that copy.
  - A kept version is reaped the moment no face pins it (after profile put
    and delete); an edit nothing pins keeps nothing.
  - Deleting the attribute drops every kept version with it.
  - Attribute.retained_versions lists what is kept and the faces pinning
    it, on attribute/list; filled on read, never stored.
  - A face pinning a kept version still presents that value, so the
    correlation index counts it among what the face carries, and a face's
    own analysis treats such a pin as carried rather than as the live
    attribute.

  The holder's override: persona/attribute/purge-version/1.0 removes kept
  versions (named, or all), re-pushes and names every face that pinned one
  (stalePins). Those faces present the entry as stale -- never the current
  value, which the holder did not choose for that counterparty. The current
  version is refused (currentVersion); that is attribute/delete. New
  PersonaStore::purge_versions, VtaClient::persona_attribute_purge_version,
  `pnm persona attribute purge-version`.

  profile/put now refuses a pin to a version neither current nor kept with
  the spec's pinnedVersionUnavailable code, naming the pins, instead of
  storing a face that presents nothing for that entry.

- **persona**: Say which entry is a face's name — entry slots ([#1605](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1605))

* build: require trust-tasks-rs 0.21.8 for persona slots and kept versions

  0.21.8 publishes trustoverip/dtgwg-trust-tasks-tf#538: the optional
  ProfileEntry and ResolvedClaim `slot`, Attribute.retainedVersions, the
  duplicateSlot codes, and persona/attribute/purge-version/1.0.



## [0.45.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.45.0...vta-sdk-v0.45.1) — 2026-09-21


### Fixed

- **sdk**: A task's declared `:notFound` is VtaError::NotFound ([#1602](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1602))

#1580 made the contexts family answer its specification's error codes,
  so a missing context now arrives as `vta/contexts/get:notFound`. The
  client recovered NotFound only from the `details.reason` marker, which
  those codes do not carry, so the rejection became a flat
  Protocol("trust task failed [vta/contexts/get:notFound]: …").

  Every Trust-Task caller that treats an absent context as a normal state
  -- look it up, create it if missing -- therefore failed instead. OpenVTC's
  community_context_e2e tests are the ones that caught it, on the bump to
  vta-sdk 0.45 (OpenVTC/openvtc#362). The same applies to app-state's and
  the persona family's declared :notFound.

  Match the local part `notFound` on any extended code, as the client
  already does for `transportUnavailable`. A different local code that
  merely contains the word (`parentNotFound`) stays a Protocol error.

- **sdk**: Honour an explicit --url on every transport, not only forced REST ([#1601](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1601))

Keyring finding VTI-14: pointing `cnm` at a host had no effect, because the
  community was resolved from the DID document instead. With VTI-15 this made
  the CLI unusable against their stack, and is why their repository carries its
  own admin client — an adoption cost, not just a bug.

  ## The cause is a layer below where it is felt

  The finding is filed against `cnm`'s vetting subcommands, and that is where an
  operator meets it: `vetting::connect` builds its `VtcClient` from
  `VtaClient::rest_url()`, so a discarded override sends it to the host the DID
  document advertises while the operator watches the host they named stay idle.

  But the discard happens in `session::connect_with_transport`. `url_override`
  was honoured on exactly two paths — forced `--transport rest`, and the
  priority-1 config `mediator_did` hint. The priority-2 path, which is what a
  DID with an advertised endpoint actually takes, destructured `rest_url` out of
  `resolve_vta_endpoint` and threaded that through, dropping `--url` on the
  floor. So this affected **every** authenticated command that later reads
  `rest_url()`, not only vetting.

  ## The fix, and what it deliberately does not do



## [0.45.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.44.0...vta-sdk-v0.45.0) — 2026-09-21


### Added

- **persona**: Say who holds an old value, where an edit landed, and what a context may call a face ([#1597](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1597))
- **vtc**: Implement vtc/join-requests/supplement/0.1 — answer a deferral in place ([#1593](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1593))

Closes the second half of Keyring's KR-03, the one `join-requests/withdraw`
  ([#1591](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1591)) left open. A community that cannot decide a request on what it was
  given defers it and says what more it needs — and the applicant had nowhere to
  put the answer. The request stays open, the dedup guard refuses a second
  application, and the only exits were withdrawing (losing your place) or waiting
  for a retention sweep neither party controls. A deferral was a dead end dressed
  as a question.

  Spec'd upstream first (dtgwg-trust-tasks-tf #526, corrected by #531, shipped in
  trust-tasks-rs 0.21.6) and implemented here against the generated types.

  ## Submit and supplement now share one definition of every verdict effect

  `apply_verdict_to_request` is extracted out of `realize_join_verdict`, which
  could not be reused as-is because it opens with `JoinRequest::new` — it decides
  a request it is creating, and a supplement decides one that already exists. The
  extraction is the point rather than a tidy-up: an admission granted by a
  supplement must mean exactly what one granted by a submission means, and two
  copies of the effect table would eventually disagree.

  The response needs no such care because it is already shared —
  `outcome_to_verdict` and `verdict_response` are submit's, and a supplement's
  `{requestId, verdict}` *is* a submission's. A client reads both with one code
  path, which is why the spec chose that shape.

  ## Vetting travels in the presentation, and the first draft of the spec said otherwise

  `vetting_facts` reads attestations out of the VP's `verifiableCredential`
  array (`vetting_credentials(vp)`). The per-request `StoredVettingFacts` row
  looks like it contradicts that — it is keyed by request id and written on every
  submit — but nothing reads it into a decision: it serves the admin view, the
  vetter sweep, and tracing a withdrawn statement to the admissions it counted
  toward.

  So a supplement that omits the attestations is one with no vetting, and this
  implementation does not quietly carry the superseded ones forward. Doing so
  would decide the request on evidence the applicant is no longer presenting —
  the same defect as merging the two presentations, by a different route. #526
  asserted the opposite; I found it writing this code, and #531 corrected the
  specification.

  ## Other decisions

  **Only a deferred request.** A `Pending` one waits on the community, not the
  applicant; accepting evidence into it would replace what a maintainer is
  mid-review on, leaving the document they were reading no longer the one they
  were asked to decide. `notAwaitingEvidence`, with an annex naming the request.

  **An invitation presented now counts.** The policy re-runs over the whole new
  presentation, and a VIC in it is part of that presentation. Consumption routes
  through the extracted applier, so the burn happens once and on the same path a
  submission's does.

  **`JoinRequestSupplemented`, not `JoinRequestSubmitted`.** Nothing was
  submitted. Conflating them would make a community's audit trail report more
  applications than it received, and lose that an admission was granted on the
  second set of evidence. `AuditEvent` is `#[non_exhaustive]`, so additive.

  ## Tests

  Five, including a dispatcher-level one pinning all three spec-declared codes.
  The deferred-only guard was verified to fail its test when removed. The
  ownership test asserts the *rendered messages* of "not yours" and "does not
  exist" are equal, not merely that both refuse — equality is what makes the task
  useless as an id oracle.



### Fixed

- **vtc**: Name the open request when a duplicate submit is refused ([#1592](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1592))

Keyring finding KR-04, the other half of the withdraw work in #1591. When the
  dedup guard refuses a second application, the refusal now says *which* request
  is in the way and what state it is in, as a typed code with a machine-readable
  annex rather than English prose on a bare `taskFailed`.

  The applicant's actual question is "wait, or withdraw?", and it is not
  answerable without the status. A `pending` request is waiting on the community
  and will resolve on its own; a `deferred` one is waiting on the applicant, so
  "await its decision" is advice that would never come true. That is the position
  Keyring's applicants were left in.

  ## The code is consumer-minted, not a spec change

  `vtc/join-requests/submit` declares no code for this. SPEC.md §8.5 permits a
  consumer — not only the spec author — to mint a namespaced code for an
  invariant the specification did not enumerate, provided the namespace is the
  slug of the request being processed. The same section's fallback rule means a
  client that does not recognise the code reads it as `taskFailed`, so this is
  additive for every existing caller and needs no upstream round-trip.

  (#1591's body claimed this half was blocked on an upstream change. That was
  wrong — §8.5 covers it.)

  ## Why a typed refusal rather than a re-read

  `submit_inner` now returns `SubmitRefusal`, whose `AlreadyOpen` variant carries
  the request id and status the dedup guard already held at the moment it fired.
  The alternative — have the Trust Task handler re-read the open request to
  describe it — would race a concurrent decision on the very request being
  described, and would report a status that was never the one the guard matched.

  `From<SubmitRefusal> for AppError` is what keeps one wording for one refusal:
  the prose lives there, and the handler renders it through the conversion rather
  than restating it.

  Both live submit surfaces move together, and deliberately so. Submit is
  reachable only as a Trust Task — over HTTPS (`post_tt`) and over DIDComm — and
  both now carry the code, which is why the two existing dedup tests changed.
  Worth recording for whoever reads those test names: the one called
  `rest_submit_dedups_...` posts a Trust Task document over HTTPS, so "REST"
  there means the transport binding, not a flat-JSON route.

  There is a flat-JSON `routes::join_requests::submit::submit` handler that
  answers 409, and it is **not mounted on any router** — `read`, `manifest`,
  `decide` and `present` are registered in `routes/mod.rs`, submit is not. It
  is dead code, left alone here because deleting it is separate scope.

  `AppError` was the obvious place for this and is the wrong one: it is not
  `#[non_exhaustive]`, so a structured variant there would be a breaking change
  to published `vti-common` for a refusal that concerns one task.

  ## Tests



## [0.44.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.43.1...vta-sdk-v0.44.0) — 2026-09-20


### Added

- **vtc**: Add vtc/join-requests/withdraw/0.1 — the applicant closes their own request ([#1591](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1591))

Keyring finding KR-03. An applicant could open a join request and then had no
  way to close it. A `deferred` request — the community answered `requestMore` —
  was the sharp case: it stays open forever, the dedup guard in `submit_inner`
  keeps matching the row so no resubmission is possible, and the only exit was
  to ask a community admin to reject it, which records the wrong outcome for
  what is actually the applicant changing their mind. Nothing but the retention
  sweeper ever closed it, on a schedule neither party controls.

  The task was spec'd upstream first (dtgwg-trust-tasks-tf #518, shipped in
  trust-tasks-rs 0.21.5) and is implemented here against the generated types.
  Payload, response and the `withdrawn` status all come from
  `trust_tasks_rs::specs::vtc::join_requests::withdraw` — never a local copy.

  ## Authorization is ownership, not membership

  An applicant holds neither a role nor a capability; that is what they are
  applying for. So the entitlement is that the proven caller is the applicant
  recorded on the request. `resolve_holder` supplies the proof — authcrypt
  sender on DIDComm, document proof signer on REST — exactly as `self-remove`
  does.

  ## The two refusals are shaped differently on purpose

    * A request that does not exist and one belonging to somebody else both
      answer `notFound`. Separating them would let a caller probe whether a
      given request id exists on this community — the same enumeration-
      resistance reasoning the vault read paths use.
    * An already-decided request answers `alreadyDecided`, because the applicant
      is entitled to the outcome of their own request and no retry changes it.

  Both go out as the extended codes the spec declares rather than through the
  generic `AppError` → reject mapping, which flattens `NotFound` and `Gone` into
  a bare `taskFailed` carrying only English. Telling "nothing to withdraw" apart
  from "already decided" without parsing prose is the whole reason the spec
  declares two codes, so a dispatcher-level test pins them.

  ## requestId is optional

  For the same reason it is optional on the status poll: an applicant whose
  submit response was lost never received one, and the id-less form is all they
  have. A supplied id is preferred over inferring from the caller, as the spec
  requires.

  ## Where the applicant's reason goes

  To the audit log, not onto the row. `JoinRequest` is a canonically-typed wire
  shape with no member for it, and `decision` means *refusal* — writing it there
  would make a withdrawn request read as rejected.
  `AuditEvent::JoinRequestWithdrawn` carries the reason alongside the previous
  status, and is the one join event whose actor and subject are the same party.
  `AuditEvent` is `#[non_exhaustive]`, so the new variant is additive.

  ## Also, partially, KR-04

  The same defect seen from the other side: the duplicate-submit `Conflict` said
  "withdraw or await its decision" while naming neither the status nor any
  withdraw mechanism. It now names both — `pending` is waiting on the community
  and will move on its own, `deferred` is waiting on the applicant and is the
  case this task exists for.

  KR-04's remaining half is not in this PR and needs an upstream change first:
  making that refusal a *typed* answer requires a `requestAlreadyOpen` code on
  `vtc/join-requests/submit`, which declares no such code today. Likewise the
  second half of KR-03 — letting a deferred applicant supplement the existing
  request rather than open a second one — is a task that does not exist yet.
  Both are follow-ups.

  ## Dependency

  The `trust-tasks-rs` workspace requirement moves 0.21.4 -> 0.21.5 because
  `vta-sdk` re-exports the generated module in its public API, so a consumer
  resolving 0.21.4 would not build. The three unrelated lines in Cargo.lock
  (`syn`, two `base64`) are pre-existing drift between the committed lock and
  what cargo resolves — any `cargo update` of any package rewrites them.

  A conformance witness is added in `trust_tasks/conformance.rs`, projected
  through the same generated builder the handler returns through rather than
  transcribed.

- **vta**: Report the subtree and the host copies a context delete could not remove ([#1577](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1577))

Takes trust-tasks 0.21.4, which added the two members the context-delete work
  needed and had nowhere to put (trustoverip/dtgwg-trust-tasks-tf#513).

  `subContexts` on `vta/contexts/preview-delete/1.0`. The preview already
  measured the subtree — #1576 made every array the union over it — but could
  not say which contexts those arrays covered, so both CLIs and the browser
  console each derived the list from `contexts/list` and matched paths
  themselves. Three copies of the agent's own cascade rule, none authoritative,
  in front of a destructive prompt. The agent decides what the cascade reaches;
  it now says so, and the consumers read it.

  `daemonCleanupErrors` on `vta/contexts/delete/1.0`. A DID whose hosting server
  would not confirm removing the published log left the deletion reported as a
  plain success, with the orphan visible only in the agent's own logs — which is
  the shape of the defect this whole change set started from. It is the
  subtree-wide form of the `daemonCleanupError` that `webvh/dids/delete/1.0`
  already reports for one DID, and both CLIs now print it after the deletion
  rather than letting a partial success read as a complete one.



### Fixed

- **tsp**: Take the SDK's re-establish fix and drop the local copy ([#1588](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1588))

#1582 worked around a race inside `TspOps::send_reestablishing`: its readiness
  read and its `SendInvite` are two separate awaits on the relationship store, and
  the peer can move our half between them — its own invite arrives, `None` +
  `ReceiveInvite` leaves us `InviteReceived`, and `SendInvite` is legal only from
  `None`. The refused invite took the payload down with it, and the D6 recovery
  reported a peer that "did not answer" a request it had never been sent.

  The workaround was a local copy of the SDK's three steps with the tolerance
  added. `affinidi-messaging-sdk` 0.26.12 (affinidi-tdk-rs#838) does that re-read
  itself, so `TspTransport::send_reestablishing` delegates again and the local
  `invite_refusal_is_benign` and its tests are gone — one owner for the decision
  rather than two that can drift.

  Two things this bump settles beyond the deletion:

  - **`vtc-service` is fixed by it.** Its registry client
    (`registry::messaging::send_tsp`) calls the SDK's form directly and never had
    the workaround. #1582 left it alone because the syncer's backoff — the one
    retry owner on that path — re-sent through the transient failure, so it
    self-healed on the next attempt. Now it does not fail in the first place.
  - **The requirement names the patch: `0.26.12`, not `0.26`.** Every
    `affinidi-messaging-sdk` requirement in the workspace moves, because on `^0.26`
    a lockfile resolving 0.26.11 would put the race back with nothing local left to
    catch it. A floor that is load-bearing rather than tidy.

  What stays from #1582 is the part the SDK cannot fix: `recover_send_tsp` telling
  `Timeout`, `Cancelled` and `SendFailed(reason)` apart instead of reporting all
  three as a silent peer, and the `AnsweringPeer` harness recording what it
  received and sent. That is what made the upstream defect readable in one CI run,
  and it is VTA-side either way.

  Design note `tsp-relationship-recovery.md` D6a updated to say where the fix now
  lives.

- **vtc**: Return the generated endorsement-type delete response, not a copy of it ([#1587](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1587))

`main` is red. #1584 renamed this route's hand-written response struct out
  of a three-way `DeleteResponse` collision and, in doing so, gave it a doc
  comment naming the task it restates — which is exactly what
  `vta-sdk/tests/generated_wire_types_census.rs` looks for. The type had
  been violating that census all along; it was invisible only because it
  carried no doc comment saying so.

  The census does not take new baseline entries, and it is right not to:
  `trust_tasks_rs::specs::vtc::endorsement_types::delete::v0_1::Response` is
  the published shape, and a local `{ typeUri }` beside it is a second
  definition that can drift. The handler now returns the generated type and
  builds it through its builder, so a response that does not match the
  schema is a construction error rather than a struct literal that compiles
  and lies.

- **resolver**: Take the shared DID resolver instead of building one ([#1581](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1581))

* fix(resolver): take the shared DID resolver instead of building one

  Twelve call sites across `vta-service`, `cnm-cli` and `vtc-service` each
  constructed their own `DIDCacheClient`. A client owns its cache, so the
  same DID was fetched once per construction rather than once per process,
  and a `did:webvh` host saw a burst of requests for what is one logical
  operation — enough to earn a 429 from its own rate limiter.

  Every one of them built
  `DIDCacheConfigBuilder::default().with_host_policy(webvh_host_policy())`,
  which is byte-for-byte what `build_did_cache_config(None)` produces, so
  taking `shared_did_resolver_from_env()` preserves behaviour and collapses
  twelve caches into the one the SDK already keeps per runtime, sidecar URL
  and host policy.

  It also fixes a second problem those sites had: by calling
  `DIDCacheClient::new` directly they never read `PNM_RESOLVER_URL`, so an
  operator who had configured a resolver sidecar — the documented mitigation
  for exactly this load — did not get it on any of these paths. The env var
  existed to spare the SDK's public API, and these call sites went around
  it.

  Three sites are deliberately left alone, and each looks convertible:

  - `vtc-service/src/server.rs` and `room-host/src/main.rs` build a plain
    default with no host policy. Converting them would add
    `webvh_host_policy()` and change which hosts are permitted — a
    security-relevant change, not a caching one, and not one to make inside
    this change.
  - `pnm-cli/src/bootstrap.rs` passes `None` on purpose. Bootstrap resolves
    the DID locally so the operator verifies the SCID and signed log on
    their own machine rather than trusting a sidecar; that `None` is the
    trust boundary, not an oversight.

  Adds the test that was missing for the property all of this now rests on:
  that two callers on one runtime get one resolver. Sharing could have
  broken and every converted site would have quietly gone back to a private
  cache with nothing failing.

  Reported as VTI-19 by the Keyring wallet team, who saw one command fetch
  `/.well-known/did.jsonl` forty times in five minutes.



## [0.43.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.43.0...vta-sdk-v0.43.1) — 2026-09-18


### Fixed

- **trust-tasks**: Let the spine decide what an inbound document is ([#1567](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1567))

* fix(trust-tasks): let the spine decide what an inbound document is

  Authorization happened in each transport, before the spine saw the
  document. That defeated the ordering the spine documents and relies on --
  'a reply carries no authority and asks for nothing' -- because a reply
  was already refused at the door by the time the spine could recognise it
  as one.

  Under DIDComm the transport's own thid correlation hid it. Under TSP,
  whose binding has no request/response of its own, a DID hosting server's
  answer to a task the VTA had itself sent came back and was ACL-refused as
  though it were unsolicited. From the outside that reads as a missing ACL
  entry, and granting one would hand a peer standing to send requests when
  all it ever needed was to answer.

  A second failure was the same missing idea: an error document was
  dispatched as a request, failed validation, and was answered with another
  error -- which the peer then did too. Neither side recognised the other's
  error as terminal, so one failure became a permanent exchange that
  stopped only when the mediator began rate-limiting.

  So a transport now hands over two things, the document and the VID it
  proved, and makes no policy decision at all. accept_from_proven_sender
  asks what the document is and only then decides: an error is terminal and
  answered with nothing; a threaded document goes to its waiter if one
  holds that thread; everything else reaches the ACL as a request.

  Threading alone deliberately does not make a reply. A step-up
  approve-response and a task-consent/decision both thread to the request
  that provoked them and are still requests -- they carry the approval --
  so the waiter decides, and with nobody waiting the document falls through
  to the normal pipeline. Treating threading as proof would have stranded
  every ceremony waiting on a human.

- **budget**: Derive a client's Trust Task budget from the VTA's own timeout ([#1566](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1566))

A client's budget and the VTA's were two unrelated literals in two crates,
  and they inverted. create_did_webvh allowed 60s; the VTA, relaying the mint
  to a DID hosting server, spends up to TSP_REPLY_TIMEOUT_SECS on the first
  send and the same again on the 7.2.2 self-repair resend. Observed live:
  60.27s and 60.58s. The caller stopped listening a few hundred milliseconds
  before the real error arrived, on every attempt, so the operator saw a bare
  timeout and never the diagnosis.

  Neither number was wrong alone. What was missing was anything relating them,
  so nothing could notice they had crossed.

  vta-sdk gains a budget module holding the shared TSP_REPLY_TIMEOUT_SECS --
  vta-service now reads it instead of keeping a second copy that can drift --
  plus the derived floor and the list of tasks the VTA answers by calling a
  third party. dispatch_trust_task raises a relaying task's budget to clear
  that floor, at the one point every transport and every caller passes
  through, including consumers outside this workspace.

  The list is conservative: a task that relays under any payload is listed,
  because a URI cannot tell that services/enable is didcomm-kind or that a
  webvh DID is server-managed. Over-listing costs a slower report of a peer
  that is gone; under-listing costs the silent timeout this exists to prevent.

  create was not alone -- every webvh verb shipped at 30s or 60s, all below
  the floor, so delete, update, rotate-keys, register-with-server and the
  agent-name ops all carried the same latent inversion.



## [0.43.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.42.1...vta-sdk-v0.43.0) — 2026-09-18


### Added

- **vtc**: A VTC provisioned from the v2 template issues hybrid credentials ([#1557](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1557))

* fix(did-templates): a key slot beyond the historical pair, and the literal it used to publish

  `slot_var`'s `{SLOT}_KEY_MB` rule is mechanical, and before this it was
  mechanical in one direction only. A `schemaVersion` 2 template could *declare* a
  third key slot — a post-quantum signing key beside the classical pair, which is
  the shape a hybrid-credential issuer needs — and then could not be loaded,
  because the placeholder that slot's own rule produces was rejected:

      Invalid("undeclared placeholder(s) { PQ_SIGNING_KEY_MB } in document
               — add them to requiredVars or optionalVars")

  Only `SIGNING_KEY_MB` and `KA_KEY_MB` were ambient, because only those two are
  in `RESERVED_VARS`. So `keys` at schemaVersion 2 ([#1530](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1530)) could express exactly
  the pair it was introduced to move beyond.

  ## Following the error's advice published a literal into a write-once log

  The advice is the defect. `optionalVars` supplies a **default**, and the
  renderer substitutes a default for any name the caller did not supply — and the
  minting flow does not supply a slot's key under a name it has never heard of.
  So declaring `PQ_SIGNING_KEY_MB` to get past the rejection passed validation
  *and rendered*:

      {
        "id": "did:webvh:x#key-2",
        "type": "Multikey",
        "publicKeyMultibase": "PLACEHOLDER-NEVER-SUBSTITUTED"
      }

  — inside `assertionMethod`, in a `did:webvh` log that is signed once and cannot
  be re-signed. `check_key_slots` already refuses a slot the document never
  publishes: a key minted and thrown away. This is the same failure wearing the
  other hat, a key published and never minted, and it arrived through the one door
  that check does not watch.

  ## What changes

  - `DidTemplate::slot_vars()` — the placeholder names the declared slots occupy,
    built from `key_slots()` rather than a second fixed list. For a v1 template it
    is exactly the two already in `RESERVED_VARS`, so v1 behaviour is untouched;
    it is what lets a v2 template name a third slot at all.
  - `check_placeholders_declared` treats those names as ambient. An author cannot
    declare a value they have no way to know.
  - `check_slot_vars_not_declared` refuses the reverse — a slot's placeholder in
    `requiredVars` or `optionalVars` — naming the slot and saying why. A v1
    template still gets `ReservedVar` from the check that runs first, unchanged.
  - An undeclared placeholder that is *shaped* like a slot's is told to declare a
    **slot**, not a variable. The generic advice pointed at exactly what the new
    check refuses; an error that recommends the defect is worse than no error.

  ## The state this leaves

  A third slot is expressible, and a VTA that cannot yet mint for it fails at
  render with `Unresolved` naming the placeholder — rather than emitting a
  document with a hole in it. Wiring derivation to the `keys` block is the next
  change; until then the loud failure is the correct one.

  Found while tracing what stands between a VTC and a second signing key: nothing
  in the chain from template to `LocalSigner::with_additional_key` could carry one.

- **sealed-transfer**: A template-bootstrap variant that can carry a second signing key ([#1556](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1556))

* fix(did-templates): a key slot beyond the historical pair, and the literal it used to publish

  `slot_var`'s `{SLOT}_KEY_MB` rule is mechanical, and before this it was
  mechanical in one direction only. A `schemaVersion` 2 template could *declare* a
  third key slot — a post-quantum signing key beside the classical pair, which is
  the shape a hybrid-credential issuer needs — and then could not be loaded,
  because the placeholder that slot's own rule produces was rejected:

      Invalid("undeclared placeholder(s) { PQ_SIGNING_KEY_MB } in document
               — add them to requiredVars or optionalVars")

  Only `SIGNING_KEY_MB` and `KA_KEY_MB` were ambient, because only those two are
  in `RESERVED_VARS`. So `keys` at schemaVersion 2 ([#1530](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1530)) could express exactly
  the pair it was introduced to move beyond.

  ## Following the error's advice published a literal into a write-once log

  The advice is the defect. `optionalVars` supplies a **default**, and the
  renderer substitutes a default for any name the caller did not supply — and the
  minting flow does not supply a slot's key under a name it has never heard of.
  So declaring `PQ_SIGNING_KEY_MB` to get past the rejection passed validation
  *and rendered*:

      {
        "id": "did:webvh:x#key-2",
        "type": "Multikey",
        "publicKeyMultibase": "PLACEHOLDER-NEVER-SUBSTITUTED"
      }

  — inside `assertionMethod`, in a `did:webvh` log that is signed once and cannot
  be re-signed. `check_key_slots` already refuses a slot the document never
  publishes: a key minted and thrown away. This is the same failure wearing the
  other hat, a key published and never minted, and it arrived through the one door
  that check does not watch.

  ## What changes

  - `DidTemplate::slot_vars()` — the placeholder names the declared slots occupy,
    built from `key_slots()` rather than a second fixed list. For a v1 template it
    is exactly the two already in `RESERVED_VARS`, so v1 behaviour is untouched;
    it is what lets a v2 template name a third slot at all.
  - `check_placeholders_declared` treats those names as ambient. An author cannot
    declare a value they have no way to know.
  - `check_slot_vars_not_declared` refuses the reverse — a slot's placeholder in
    `requiredVars` or `optionalVars` — naming the slot and saying why. A v1
    template still gets `ReservedVar` from the check that runs first, unchanged.
  - An undeclared placeholder that is *shaped* like a slot's is told to declare a
    **slot**, not a variable. The generic advice pointed at exactly what the new
    check refuses; an error that recommends the defect is worse than no error.

  ## The state this leaves

  A third slot is expressible, and a VTA that cannot yet mint for it fails at
  render with `Unresolved` naming the placeholder — rather than emitting a
  document with a hole in it. Wiring derivation to the `keys` block is the next
  change; until then the loud failure is the correct one.

  Found while tracing what stands between a VTC and a second signing key: nothing
  in the chain from template to `LocalSigner::with_additional_key` could carry one.



### Fixed

- **sealed-transfer**: A V1 bundle must still open, whatever its keys decode to ([#1561](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1561))

#1556 made the V1 -> V2 key-material lift **refuse** any key whose multicodec it
  could not classify, and argued for it: a key this build cannot classify is one it
  should not install. #1557 then pointed every runner at the V2 path.

  Together those apply the strictness to **every V1 bundle from every existing
  VTA** — rejecting, at open time, what the V1 path had always accepted, over a
  field the V1 path did not even have:

      WorkflowFailed("could not open returned bundle: sealed reply could not be
      decoded: key material for 'did:key:z6MkAdminMediator' carries a public key
      whose multicodec names no algorithm this build knows")

  This blocks the open Release PR ([#1552](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1552)), which is the only thing standing between
  `main` and a published `vta-sdk`.

  ## The reversal

  Each key's type now comes from its multicodec prefix when that classifies — the
  bytes are the ground truth about the bytes — and from what the V1 format
  **defines** the slot to be when it does not.

  That is not a default. `DidKeyMaterial` documents its two slots as an Ed25519
  signing keypair and an X25519 key-agreement keypair, and the format admits
  nothing else; "V1" *means* that pair. Reading the multicodec was only ever a
  cross-check on a format that already states the answer, and failing closed on it
  bought nothing:

  - Nobody acts on `key_type` for the classical pair. The consumer decodes the
    private half with its own explicit codec check
    (`VtcKeyBundle::ed25519_private_bytes`), so a mislabelled pair cannot reach a
    signer.
  - Refusing, by contrast, could fail provisioning outright for a bundle that
    worked yesterday.

  **An additional signing key is still never inferred.** Those exist only in a V2
  bundle, where the producer stated the algorithm outright — and there `key_type`
  *is* load-bearing, because it selects the cryptosuite. The inference is confined
  to the one place the format fixes the answer.

  ## How it was missed, which is the more useful half

  `cargo test -p vta-sdk --all-features` is a Feature combos step. It was not in
  the CI command list I worked from, so it was never run: `cargo test --workspace`
  takes default features and never compiles `provision_client_e2e` at all.
  `--all-features` was run for *clippy* only, which compiles the tests but does not
  execute them — so the regression was invisible to everything that did run.

  This is the trap CLAUDE.md and the PQC plan both name — "a feature-gated module
  is silently not compiled" — reached from the one angle neither spells out: the
  gate hiding a *test*, not a module.

  All fourteen Feature combos commands now pass locally, not just the two that
  failed.

- **did-templates**: A key slot beyond the historical pair, and the literal it used to publish ([#1554](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1554))

`slot_var`'s `{SLOT}_KEY_MB` rule is mechanical, and before this it was
  mechanical in one direction only. A `schemaVersion` 2 template could *declare* a
  third key slot — a post-quantum signing key beside the classical pair, which is
  the shape a hybrid-credential issuer needs — and then could not be loaded,
  because the placeholder that slot's own rule produces was rejected:

      Invalid("undeclared placeholder(s) { PQ_SIGNING_KEY_MB } in document
               — add them to requiredVars or optionalVars")

  Only `SIGNING_KEY_MB` and `KA_KEY_MB` were ambient, because only those two are
  in `RESERVED_VARS`. So `keys` at schemaVersion 2 ([#1530](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1530)) could express exactly
  the pair it was introduced to move beyond.

  ## Following the error's advice published a literal into a write-once log

  The advice is the defect. `optionalVars` supplies a **default**, and the
  renderer substitutes a default for any name the caller did not supply — and the
  minting flow does not supply a slot's key under a name it has never heard of.
  So declaring `PQ_SIGNING_KEY_MB` to get past the rejection passed validation
  *and rendered*:

      {
        "id": "did:webvh:x#key-2",
        "type": "Multikey",
        "publicKeyMultibase": "PLACEHOLDER-NEVER-SUBSTITUTED"
      }

  — inside `assertionMethod`, in a `did:webvh` log that is signed once and cannot
  be re-signed. `check_key_slots` already refuses a slot the document never
  publishes: a key minted and thrown away. This is the same failure wearing the
  other hat, a key published and never minted, and it arrived through the one door
  that check does not watch.

  ## What changes

  - `DidTemplate::slot_vars()` — the placeholder names the declared slots occupy,
    built from `key_slots()` rather than a second fixed list. For a v1 template it
    is exactly the two already in `RESERVED_VARS`, so v1 behaviour is untouched;
    it is what lets a v2 template name a third slot at all.
  - `check_placeholders_declared` treats those names as ambient. An author cannot
    declare a value they have no way to know.
  - `check_slot_vars_not_declared` refuses the reverse — a slot's placeholder in
    `requiredVars` or `optionalVars` — naming the slot and saying why. A v1
    template still gets `ReservedVar` from the check that runs first, unchanged.
  - An undeclared placeholder that is *shaped* like a slot's is told to declare a
    **slot**, not a variable. The generic advice pointed at exactly what the new
    check refuses; an error that recommends the defect is worse than no error.

  ## The state this leaves

  A third slot is expressible, and a VTA that cannot yet mint for it fails at
  render with `Unresolved` naming the placeholder — rather than emitting a
  document with a hole in it. Wiring derivation to the `keys` block is the next
  change; until then the loud failure is the correct one.

  Found while tracing what stands between a VTC and a second signing key: nothing
  in the chain from template to `LocalSigner::with_additional_key` could carry one.



## [0.42.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.42.0...vta-sdk-v0.42.1) — 2026-09-17


### Added

- **vta-sdk**: Expose relate_tsp_trust_task_leg for the connect_auto + enable two-step ([#1547](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1547))

OpenVTC's `connect_auto` + `enable_tsp_trust_tasks` two-step attaches the TSP
  Trust-Task leg but has no public way to form the Rev 3 §7.2.2 relationship for
  it, so a Rev 3 VTA silently drops the consumer's first Trust Task. The only
  relate was `pub(crate) relate_trust_task_leg`, reachable only from inside the
  crate via `connect_didcomm_with_tsp` (which relates internally).

  Add a thin public wrapper, `relate_tsp_trust_task_leg`, over that existing
  idempotent (state-read guarded) internal relate. No behavior change: it forwards
  verbatim, so calling it after `enable_tsp_trust_tasks` forms the relationship,
  and it is a no-op when the Trust-Task surface is not on TSP.

- **vta-sdk**: A TSP client re-forms a dropped relationship and retries a safe task ([#1544](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1544))

TSP Rev 3 §7.2.2 is symmetric and silent: if the VTA loses its half of a
  relationship (idle eviction, key rotation, a fresh redeploy) it *drops* the
  peer's next frame with no reply. A fresh `pnm` process recovers on its own
  because it re-invites every run ([#1540](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1540)). A client whose relationship store still
  reads "related" — a long-lived process, or a durable store — never re-invites
  (`relate` short-circuits on the local state) and just times out, forever.

  This wires the client-side send-path self-repair — the first consumer of
  `affinidi-messaging-sdk`'s `reset_relationship` in this workspace, and design
  note `tsp-relationship-recovery.md`'s D4. `VtaClient::dispatch_trust_task` now
  treats a TSP reply-timeout as a possible §7.2.2 drop and, across all three leg
  shapes (pure, multiplexed, separate), re-forms the relationship — reset the
  local half to `None`, re-invite through the existing `relate` — leaning on D2's
  reconcile transition so the reset is safe even when the peer had not actually
  forgotten.

  The resend is gated on `vta_sdk::retry_safety`, because a §7.2.2 drop is
  indistinguishable from a lost reply and a blind resend is only safe when a second
  execution does no harm: a `ReadOnly`/`RetrySafe` task is resent once here; a
  `Keyed`/`KeyedSecret`/unknown task is *healed* (so the next attempt lands) but
  its resend is left to `VtaClient::idempotent`, the one retry owner that holds a
  stable key. So this never double-executes a mutation and never stacks a second
  retry loop on the idempotency one. It is the synchronous, per-call form — a
  single inline retry, no single-flight/backoff coordinator (that stays for the
  D6 outbox integration).

- **did-templates**: Clients carry a post-quantum template on the task version that can hold it ([#1542](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1542))

The last piece of Phase 2. A `keys` block now travels end to end: authored by an
  operator, sent on a task version that can express it, accepted by the VTA,
  minted with the right algorithm, recorded as what it is, published in the
  document, and read correctly by a verifier.

  ## The task version follows the template version

  `create` and `update` pick their URI from `template.schema_version` rather than
  always sending 3.0.

  Always sending 3.0 would break this client against every VTA deployed before
  3.0 existed, for templates those VTAs serve perfectly well. A `schemaVersion` 1
  template has nothing 2.0 cannot express, so demanding 3.0 buys nothing and costs
  compatibility. A `schemaVersion` 2 template genuinely cannot travel on 2.0, so
  demanding 3.0 turns a silent failure into `UnsupportedType` naming the version —
  and an older VTA could not mint the keys that template asks for either, so the
  refusal is the correct answer rather than an obstacle.

  Reads go to 3.0 unconditionally, because a 2.0 read now refuses to return a v2
  record: a client pinned to 2.0 could not see post-quantum templates at all.

  ## A gap #1538 left, closed here

  That PR's ceiling guarded what a caller could SEND and not what the service
  would RETURN. A `schemaVersion` 2 template fetched through a 2.0 read came back
  carrying a `keys` block, under a response schema that pins `schemaVersion` to
  `const: 1` and sets `additionalProperties: false` — the caller received a
  document its own specification says cannot exist.

  `list` refuses the whole listing rather than filtering. Quietly dropping v2
  templates would be worse than an error: an operator would see a list with the
  post-quantum templates missing and conclude they had never been created.

  ## Censuses, again

  `retry_safety` required the new URIs classified, and `ALL_URIS` required them
  registered before a classification was allowed to name them. Both are
  mechanical; recording them because the pair together is what stops a URI being
  served, retried or classified without the other two knowing.

  One e2e test failed correctly: its scripted responder answered `list/2.0` while
  the client had moved to 3.0, so it returned `no handler`. Moved, with a note —
  a future reader hitting that should find the reason rather than assume the
  responder is broken.

  Workspace and VTC suites clean; clippy clean under `-D warnings`; rustfmt clean.

- **did-templates**: The VTA accepts did-templates 3.0 alongside 2.0 ([#1538](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1538))

Registers `create`, `update`, `get` and `list` at 3.0 — the versions whose
  template schema can carry a `keys` block — and bumps `trust-tasks-rs` to 0.21.3,
  which is the release that publishes them.

  `delete` and `render` are deliberately absent. Neither carries a template shape,
  so neither gained a 3.0.

  ## Not a cutover, and not an ad-hoc dual-accept

  This surface's precedent is a clean cutover: the twelve 1.0 URIs were dropped in
  the change that introduced 2.0. That was right there — 1.0 carried two competing
  scope hierarchies, so keeping it meant keeping the ambiguity.

  It is wrong here. 2.0 has no defect; it simply cannot express a post-quantum
  template, and remains a correct way to manage a v1 one. A cutover would force
  every client to update in lockstep with the VTA for no safety gain.

  So this uses the mechanism the repository already has for exactly this:
  `SUPERSEDED_TASKS`. Both versions dispatch, a 2.0 response carries
  `supersededBy` so the caller learns where to go, and the usage counter lets
  removal wait on an observed zero rather than a guessed date. `every_dual_accepted_spec_marks_its_older_forms_superseded`
  already enforces the invariant I was otherwise about to assert by hand.

  ## The ceiling, which is the part nothing else would catch

  `parse_payload` is plain serde on a hand-rolled body type — there is no
  per-version schema validation at runtime, so the task URI is the ONLY thing
  carrying the spec version. Once 2.0 and 3.0 reach one handler they are
  indistinguishable inside it, and a 2.0 caller could send a `schemaVersion` 2
  template with a `keys` block that `vta/_shared/0.1` forbids by pinning
  `schemaVersion` to `const: 1`.

  That would leave this service quietly more permissive than the specification it
  publishes, and nothing would notice: the conformance fixtures check payload
  shapes, not which URI dispatched them.

  So the handler reads its own dispatching URI and holds the template to what that
  version can express. An unrecognised version gets the NARROW ceiling — defaulting
  permissive would mean a future version silently accepting templates it never
  promised to, invisibly.

  ## Three things the conformance census caught

  Worth recording, because each would have shipped:

  1. **Serving 3.0 URIs against a registry that did not know them.** VTI pinned
     `trust-tasks-rs` 0.21.1; the 3.0 specs are in 0.21.3.
  2. **A made-up spec URI in my own test fixture** — twice, including the bare
     stem, because the produced-URI census greps source for spec-URI literals. It
     is now derived from `TASK_DID_TEMPLATES_CREATE_3_0` by stripping the version,
     so no literal exists and the test survives the URI moving.
  3. **Four dispatched URIs with no witness.**

  On the third: the new witnesses carry a `schemaVersion` 2 template, not the
  existing v1 fixture. A 3.0 witness carrying a v1 template would pass while
  proving nothing about the `keys` block 3.0 exists for — and would keep passing if
  that block were dropped from the published schema. The fixture publishes both key
  slots, so it also exercises the rule that a declared slot whose placeholder never
  appears is refused.

  Workspace and VTC suites clean; clippy clean under `-D warnings`; rustfmt clean.



### Documentation

- Relocate root design notes into docs/, drop stray files ([#1541](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1541))

Move three design/review docs out of the workspace root into
  docs/05-design-notes/ where the rest of the design notes live:

  - sealed-bootstrap.md
  - phase5-cutover.md
  - AUDIT-TRAIL-REVIEW.md -> audit-trail-coverage-review.md (lowercase-kebab
    to match the directory convention)

  Update the four references to sealed-bootstrap.md accordingly (CLAUDE.md,
  docs/02-vta/cold-start.md, docs/05-design-notes/enterprise-fleet-management.md
  resolves same-dir, and the vta-sdk/src/sealed_transfer/mod.rs module comment).

  Remove affinidi-ai-agents-deck.html from the repo — it is a standalone
  presentation deck and now lives under ~/devel/publications/ with the other
  HTML decks. (tsp-rev3-relationships.html was untracked and moved there too;
  did.jsonl and .DS_Store were gitignored local artifacts, deleted from the
  working checkout.)

  No code behaviour changes.



### Fixed

- **vta-sdk**: The Auto connect path forms the TSP relationship it cannot reply without ([#1540](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1540))


## [0.42.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.41.1...vta-sdk-v0.42.0) — 2026-09-17


### Added

- **keys**: An operator can create a post-quantum key, and see which axis it protects ([#1535](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1535))

Two gaps, one of which made everything upstream unusable in practice.

  ## `keys create` could not make a PQC key

  The VTA has been able to derive ML-DSA-44 and ML-DSA-65 since the BIP-32 work
  landed, and since the derived key started carrying its own algorithm it records
  them correctly too. But the CLI matched exactly three strings:

      "ed25519" | "x25519" | "p256" => ..., other => Err("unknown key type")

  So every post-quantum capability in the stack sat behind a front door that could
  not ask for it. `--key-type mldsa44` now works.

  `keys import` deliberately still refuses them, and says why. The VTA validates
  imported key material per algorithm and has no ML-DSA checker, so offering it
  here would take an operator's private key and fail at the far end. The refusal
  names the gap and points at `keys create`, rather than the generic "expected
  ed25519, x25519, or p256" — which reads as "no such algorithm" and would send
  someone looking in the wrong place.

  ## "Is this post-quantum?" has no single answer

  `QuantumPosture` makes that structural rather than a matter of remembering.
  Signature resistance and confidentiality resistance are separate facts, they
  migrate on different timetables, and today the second is false almost
  everywhere: an identity can sign with ML-DSA-44 while still agreeing keys with
  X25519.

  Collapsing those into one badge is wrong in the direction that matters. A reader
  shown "post-quantum" for such an identity has been told its recorded traffic is
  safe from harvest-now-decrypt-later, and it is not. So every label names its
  axis — `mldsa44 (post-quantum signing)`, `x25519 (classical key agreement)` —
  and a test holds them to it.

  There is deliberately no `PostQuantumKeyAgreement` variant. Nothing a DID
  document publishes can answer that axis affirmatively today: the hybrid KEM this
  stack uses lives in the TSP transport, not in a verification method. Adding the
  variant before that is true would let a renderer claim something nothing can do.

- **did-templates**: A template declares which algorithms its keys use ([#1530](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1530))

`schemaVersion` 2 adds a `keys` block: each slot says what it is for and which
  algorithms are acceptable, most preferred first.

      "keys": {
        "signing": { "purpose": "signing", "algorithms": ["mldsa44", "ed25519"] },
        "ka":      { "purpose": "keyAgreement", "algorithms": ["x25519"] }
      }

  A list rather than one algorithm because a fleet does not migrate atomically:
  this says *mint ML-DSA-44 if this VTA can, otherwise Ed25519*, so one template
  serves a VTA with post-quantum support and one without, and stops being a
  fallback the day the fleet finishes upgrading.

  ## v1 is v2 with the historical keys block

  The idea the whole change rests on. A `schemaVersion` 1 template has no `keys`
  block and is not thereby key-less — it means the pair this stack has always
  minted, which is exactly what its `{SIGNING_KEY_MB}` and `{KA_KEY_MB}`
  placeholders refer to. `DidTemplate::key_slots()` returns that, so a v1 and a v2
  template take one code path and raising `SCHEMA_VERSION_MAX` cannot change how a
  v1 template renders. A test asserts every built-in still declares exactly the
  Ed25519/X25519 pair, and fails by name when the default is perturbed.

  The slot-to-placeholder rule is mechanical — `{SLOT_UPPERCASE}_KEY_MB` — and was
  chosen so `signing` and `ka` produce the two names v1 already uses rather than
  being special-cased.

  ## What validation refuses, and why each would otherwise be silent

  - **A `keys` block on a v1 template.** Ignoring it means a template asking for
    ML-DSA gets Ed25519 without complaint — a deployment that believes it is
    post-quantum and is not.
  - **An empty algorithm list.** "No preference" would inherit whatever the
    implementation defaulted to, which is the same failure by another route.
  - **An algorithm that cannot serve its purpose** (X25519 signing, ML-DSA
    agreeing). The alternative is a well-formed DID document whose `keyAgreement`
    entry nothing can use.
  - **A declared slot the document never publishes.** The key is minted and not
    published, so every verifier still sees only the classical key while the
    operator believes otherwise — and a derivation path is consumed forever. This
    check caught this PR's own test fixture, which is the best argument for it.
  - **A slot placeholder no slot declares**, which would render as a literal.

  ## Breaking

  `DidTemplate` gains a field, so a struct literal no longer compiles — one
  conformance fixture in `vta-service`, fixed here. `DidTemplate` is deliberately
  NOT marked `#[non_exhaustive]`: that would break every external literal
  permanently to save one in-workspace call site, and templates are authored as
  JSON rather than built by hand.



### Fixed

- **proof**: A verification method's key type is read, not assumed ([#1528](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1528))

`TrustTaskVmResolver` ended both of its resolution paths with

      Ok(ResolvedKey::new(KeyType::Ed25519, bytes))

  regardless of what the DID document declared. That was never wrong, because
  every key this stack minted was Ed25519 — and it stops being true the moment a
  DID carries an ML-DSA key.

  The failure it produces is the bad kind. A PQC key is not rejected: it is
  extracted successfully and handed to the verifier **labelled Ed25519**, so
  "this proof uses a suite I must check differently" presents as "this Ed25519
  signature does not verify". That points an investigator at the signature, which
  is fine, rather than at the key, which is not. A hardcoded type cannot be wrong
  in a way anyone notices until it is wrong in a way nobody can debug.

  `get_public_key_bytes` cannot answer the question — it decodes the multikey and
  returns the payload, dropping the prefix that names the algorithm — so
  `declared_key_type` reads the `publicKeyMultibase` and matches its multicodec
  prefix against `KeyType::multicodec_public()`. That is this workspace's single
  codec table (VTI#1502), pinned against a named revision of the multicodec
  registry by affinidi-tdk-rs#798, so a wrong prefix is wrong in exactly one
  place and a test already says so.

  The match has no wildcard, deliberately. `#[non_exhaustive]` binds other
  crates, not the one defining the type, and this module is inside it — so adding
  a `KeyType` variant breaks this match on purpose, and whoever adds a key type
  is made to say how a verifier should read it rather than having it fall to a
  default. Defaulting is what caused this.

  ## The VTC half is a message, not a check

  `resolve_verifying_key`'s `[u8; 32]` coercion stays: that path builds an
  Ed25519 `VerifyingKey` and nothing else will do. What changed is what it says.

  "key is not 32 bytes" names the symptom and hides the cause. The realistic way
  to reach it is a verification method carrying a post-quantum key — ML-DSA-44 is
  1312 bytes, ML-DSA-65 is 1952 — and an operator reading "not 32 bytes" has
  every reason to suspect a truncated or corrupt key and none to suspect the
  algorithm. It now reports the actual length, names the likely algorithm, and
  says which path refused it.



## [0.41.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.41.0...vta-sdk-v0.41.1) — 2026-09-16


### Fixed

- **vta-sdk**: A TSP client forms the relationship it cannot send without ([#1527](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1527))


## [0.41.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.40.0...vta-sdk-v0.41.0) — 2026-09-16


### Added

- **backup**: Back up a DIDComm/TSP-only VTA with the chunkedTrustTask algorithm ([#1522](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1522))

* build(deps): trust-tasks-rs 0.21.1, the release carrying the chunked backup specs

  0.21.1 is the first release with `vta/backup/get-chunk/1.0`,
  `put-chunk/1.0`, `initiate-{export,import}/1.1` and
  `finalize-import/1.1` (trustoverip/dtgwg-trust-tasks-tf#474). A
  dispatched URI the registry has no schema for fails
  `every_served_uri_has_a_published_spec_or_is_tracked_debt`, so the floor
  moves with the tasks that need it.



### Fixed

- **webvh**: Refuse to delete a DID whose hosting server is unregistered ([#1518](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1518))

`dids delete` on a DID whose `server_id` was no longer registered deleted the
  local record and skipped the delete on the hosting server without reporting
  it. `get_server` returning `None` set no `daemon_cleanup_error`, so the published
  did.jsonl stayed live on the host, and the only credentials that could remove
  it (the record's mnemonic and the DID's keys) were deleted with the record.

  VTI R2.1 (Remote-First): no local commit before the remote effect. The deletion
  now refuses up front, before revoking or deleting anything, as a `Conflict`
  blocker on REST, DIDComm and TSP. The message names the fix: re-register the
  server with `servers add --id <id> --did <server-did>` and retry. The offline
  preview shows the same blocker. Serverless DIDs are unaffected.

  `vta did-mgmt dids delete --local-only` is the explicit opt-in for a host that
  is gone for good, where `servers add` cannot succeed because the server DID no
  longer resolves. It is honoured only for an unregistered server. For a
  registered or serverless DID it is refused. The result says the host copy
  remains. It is offline-only because the `vta/webvh/dids/delete/1.0` payload is
  generated from the specification with `additionalProperties: false`. An online
  opt-in needs a `localOnly` member in dtgwg-trust-tasks-tf first.

  `pnm did-mgmt dids delete` also discarded `daemonCleanupError`, the partial
  success the specification says a consumer MUST surface, because the SDK's
  `delete_did_webvh` returns `()`. The new
  `VtaClient::delete_did_webvh_with_outcome` returns the generated response type,
  and the CLI prints the warning.

  Library additions: `DeleteDidOptions`, `delete_did_webvh_with`,
  `plan_did_deletion_with`, and `MockVta::webvh_host_deletes`.



## [0.40.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.39.0...vta-sdk-v0.40.0) — 2026-09-16


### Added

- **tsp**: Adopt Rev 3, and give a TSP session a way to form a relationship ([#1512](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1512))

* docs(tsp): inventory what Rev 3 costs this repository

  Trust Spanning Protocol Rev 3 changed the crypto mode, the version byte,
  the long count-code prefix, the ciphertext code and layout, the `-E`
  count's meaning, the signature code and every payload layout at once.
  There is no compatibility mode: nothing a Rev 2 peer packs can be
  unpacked by a Rev 3 one, in either direction. So the stack flips
  together, and this repository is the last part of it with no plan
  written down.

  The inventory was produced by reading the `tsp-rev3` branch of
  affinidi-tdk-rs against this repository's own call sites, so it names
  files rather than describing intentions. Three things worth knowing
  without reading it:

  **The functional change is one arm.** §7.2.2 says an endpoint SHOULD
  drop an application message from a VID it holds no relationship with,
  and the SDK gates on that by default. SDK 0.22's `unpack_message`
  returns an `InboundTsp` enum instead of a payload, and its `Control`
  variant is what `handle_tsp` has to grow: record the invite, then decide
  whether to accept it. `affinidi-messaging-didcomm-service`'s listener is
  a worked reference for the shape.

  **It fails silently.** A dropped message answers nothing, so a VTA that
  does not answer invites looks from every client like a transport that
  accepts connections and never replies. The wallet already sends the
  invite and waits five seconds before sending anyway, which means an
  unmigrated VTA that does not gate keeps working and one that does goes
  quiet — and neither state produces an error anyone can see. That is the
  reason this is written down before the work rather than during it.

  **There is an authorization decision to take.** Whether the VTA accepts
  an invite from any authenticated sender, or only from one the ACL
  already knows. The narrow reading breaks provisioning — a wallet talks
  to the VTA *in order to* be provisioned — so the broad one is almost
  certainly right, but it should be a decision rather than whatever the
  first implementer assumes.

  No code change. The work is blocked on an `affinidi-tdk` release
  carrying `affinidi-tsp` 0.2.0, and this workspace deliberately has no
  `[patch.crates-io]` to get ahead with — the note at the bottom of
  Cargo.toml records the duplicate-`vta-sdk` incident that removed it.

- **sdk**: Type rate-limit refusals and say who sent them ([#1511](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1511))

A 429 became VtaError::Other("429: Too Many Requests"), with no hint and
  the Retry-After header discarded; through the boxed session auth path it
  became VtaError::Auth, telling the operator to re-authenticate.

  Add VtaError::RateLimited { limited_by, retry_after, limiter, url } with a
  non_exhaustive RateLimitSource (Vta, Vtc, Mediator, DidHost, Upstream) read
  from the x-rate-limit-source header; an unlabelled 429 is Upstream (proxy,
  load balancer, or older VTA). Every VTA HTTP status mapping in the SDK now
  reads headers. idempotent retries a rate limit whose wait fits
  MAX_RETRY_AFTER and surfaces a longer one at once. The CLI renders who
  refused, how long to wait, and which knob to turn; every key name lives in
  vta_sdk::rate_limit.



### Fixed

- **backup**: Typed refusals for backup on a DIDComm/TSP-only VTA ([#1516](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1516))

The descriptor flow (`pnm backup export|import`) is REST-only: its
  `stream` algorithm moves the bytes over the VTA's HTTPS blob endpoint.
  A DIDComm/TSP-only VTA could not be backed up remotely, and every layer
  reported that badly.

  - SDK: `post_trust_task` refused DIDComm/TSP clients with `Validation`
    ("your request is wrong") although the same request succeeds over
    REST. It now returns `VtaError::UnsupportedTransport` naming
    `--transport rest`, as do `download_blob`/`upload_blob` when a client
    has no REST leg (their 429 → `RateLimited` mapping is unchanged). A
    DIDComm client's `rest_url` is still not used: it can come from the
    caller rather than from an advertised `VTARest` service, and the flow
    must not downgrade past what the peer advertises.
  - Server: a VTA with no `public_url` answered `initiate-*` with an opaque
    `internalError`, after already staging the bundle. It now refuses up
    front with the code `vta/backup/initiate-{export,import}/1.0` declare,
    `<slug>:transportUnavailable`, and the client maps that to
    `UnsupportedTransport`.
  - CLI: `--use-rest-legacy` on a DIDComm client silently sent the whole
    envelope as one mediator message (refused above 1 MiB, seen as a
    timeout). It now warns with the size caveat and `--transport rest`.
    Import no longer uploads the bytes twice: the commit finalizes the
    previewed bundle (new `VtaClient::backup_finalize_import`), and
    re-uploads only when the slot was already collected (not-found). A
    conflict is surfaced rather than retried, because it may mean "already
    committed" and commit is not idempotent.
  - retry_safety: initiate-export's reply carries the secret
    `transportToken`, not complete-export's; the classifications were
    swapped to match (initiate-export → KeyedSecret, complete-export →
    Keyed) so the token is never cached in the dedup store.
  - Docs: stale status line, non-existent offline `vta backup` command,
    the appstate note's claim that blobs work for DIDComm clients, the SDK
    "works on every transport" claim, and an operator note on backup for a
    DIDComm/TSP-only VTA. The planned transfer algorithm is renamed
    `chunkedTrustTask` (SPEC §4.10 casing) and specified upstream in
    trustoverip/dtgwg-trust-tasks-tf#474.



## [0.39.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.38.2...vta-sdk-v0.39.0) — 2026-09-16


### Added

- **keys**: ML-DSA key types, and one codec table instead of two ([#1502](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1502))
- **vtc**: Verify a Trust Task's proof in the spine, where the bytes still exist ([#1501](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1501))

* feat(vtc): verify a Trust Task's proof in the spine, where the bytes still exist

  A proof covers the document as it was **sent**. `rooms/*` handlers verified it
  themselves, from the `TrustTask<Value>` they were handed — which works only
  while they are handed the document verbatim.

  They cannot keep doing that. Keying dispatch on the payload type hands a handler
  `TrustTask<P>`, and re-deriving the signed bytes from a parsed payload is sound
  only if `P` round-trips losslessly. None does: parse a document into a type that
  does not know one of its members and the member is gone, so the canonicalisation
  differs and a valid proof is refused. Pinned by
  `vta-sdk/tests/typed_proof_verify.rs`.

  So verification moves to `dispatch_trust_task_core`, which is the last point at
  which the received bytes exist, and the verified signer travels on
  `JoinAuthCtx`.

  ## Gated on the specification, so nothing existing moves

  The spine verifies when — and only when — `Payload::IS_PROOF_REQUIRED` says to,
  read through `schema_index::spec_policy_for` from the same generated bindings
  the schemas come from. That is framework §7.2 item 8 rather than a new rule, and
  it is a no-op for every task whose specification does not require a proof, so no
  request this service accepts today starts being refused.

  Two tests hold both halves: every `rooms/*` URI must declare the requirement
  (otherwise the handlers below would receive an empty presenter), and at least
  one dispatched task must *not*, or the condition would be indistinguishable from
  verifying unconditionally and the change would stop being additive.

  ## The rooms handlers keep invariant I5

  They take the verified signer and no context. That is not a weakening: a signer
  is a cryptographic fact about the request, not an authority this service
  confers. A room operation is still authorized by the authority chain the room
  itself issued — never by this service's ACL, roster or session.

  Ten call sites of `presenter_and_verifier` collapse to a synchronous, infallible
  call, and `handle_create`'s own verification block goes with them.

  ## The tests still prove what they proved

  A test that called a handler with a presenter of its own choosing would assert
  nothing about the signature — only that the handler uses the argument it was
  given. So the test module shadows each handler with a shim that verifies the
  document exactly as the spine does and passes the resulting signer. The call
  sites are untouched, and what they demonstrate is unchanged: the identity a room
  operation is authorized against is the one that signed the request.

  Rebased onto `main` after #1500 merged; `verify.rs` is identical to what landed
  there, so only this change remains.

- **sdk**: Verify a Trust Task proof against the typed document ([#1500](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1500))

`verify_trust_task_proof_with` took `&TrustTask<Value>`. That constrained
  nothing cryptographically — `eddsa-jcs-2022` canonicalises whatever serialises,
  and the payload's Rust shape is not part of the proof — while forcing every
  typed caller to convert first.

  The conversion is the hazard, not the cost. Re-serialising a document *before*
  checking its signature is the one step in the path that can change what was
  signed; `vta_sdk::tsp_binding::wrap_envelope` hand-rolls its JSON rather than
  reparse-and-reserialise for exactly this reason, on the carriage side.

  ## Why now

  Keying dispatch on the type (`trust_tasks_rs::AsyncDispatcher`, the mechanism
  chosen for the VTC/openvtc carriage work) hands a handler `TrustTask<P>`. Every
  proof-checking handler would then have had to round-trip back to `Value` purely
  to satisfy this signature — a mandatory reserialise, immediately before the
  signature check, in the part of the system where that is least acceptable.

  ## Scope



## [0.38.2](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.38.1...vta-sdk-v0.38.2) — 2026-09-15


### Added

- **vtc**: Retry and discard a failed sync job from the console ([#1493](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1493))

The queue became visible in #1487 and comparable against the registry in #1489,
  and in both the answer to "so fix it" was: stop the daemon and run a CLI. The
  mutation could not be a route, because binding a `spec/vtc/registry/…` Trust
  Task URI ahead of its upstream specification is what `trust_task_manifest.rs`
  refuses.

  trustoverip/dtgwg-trust-tasks-tf#460 specified the family and trust-tasks-rs
  0.20.6 publishes it, so the four tasks bind and the buttons work:

  - `GET  /v1/registry/sync-jobs`         `…/sync-jobs/list/0.1`
  - `POST /v1/registry/sync-jobs/retry`   `…/sync-jobs/retry/0.1`
  - `POST /v1/registry/sync-jobs/discard` `…/sync-jobs/discard/0.1`
  - `GET  /v1/registry/records`           `…/records/list/0.1`

  The offline `vtc sync-jobs` CLI stays. It is the break-glass path for a daemon
  that will not start, which is exactly when an HTTP route is no use, and both
  surfaces go through `sync_jobs_cli::requeue` and the same eligibility rule, so
  "only a Failed row may move" is written once.

  Where the two deliberately differ is in how they refuse. Retry *reports* an
  ineligible row (`skipped`, with `notFailed` or `notFound`) rather than failing,
  so one row the reconciler picked up cannot defeat a bulk retry, and a job swept
  between the page load and the click is an ordinary race. Discard *raises*
  409/404, because the request names exactly one job and there is no partial
  outcome to describe. Bulk retry is `allFailed: true` rather than an omitted
  `jobId` — a client bug that drops the identifier must not become a bulk
  operation — and discard has no bulk form at all.

  Two census gates caught real defects on the way, both worth recording:

  - `generated_wire_types_census` rejected the two query structs I had written
    by hand. It was right: they restated `…/list/0.1`'s payload. The handlers now
    take the generated `Payload` as the `Query` extractor, and the OpenAPI
    parameters are declared inline rather than derived from a mirror.
  - `every_bound_published_uri_has_a_witness` required a conformance fixture per
    bound URI. Added four, transcribed from what the handlers build — including
    that a failed job carries no `nextAttemptAt`, because it has no schedule and
    claiming one would be the response asserting something untrue.

  Every `#[non_exhaustive]` generated enum is matched with an explicit refusal
  rather than a catch-all that guesses. A future spec release naming a fourth
  retry target must not be silently read as one of the existing two.



### Fixed

- **tsp**: Every client seals Trust Tasks in the binding envelope ([#1488](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1488))

#1478 gave the VTA's TSP receiver the published `trust-tasks-tsp` binding and
  cut the browser wallet over with it. Every Rust client kept sealing the bare
  document, so the VTA refused all of them:

      refused a TSP frame that is not a binding envelope
        reason=TSP payload is not a `…/binding/tsp/0.1/envelope` envelope
               (got `…/spec/messaging/ping/0.1`)

  A TSP trust ping, and `keys/export-secret/0.1` from openvtc, are the two that
  were reported; the cause is one missing call, in the send funnels every TSP
  client in this workspace goes through — `TspSession::send_document` (so
  `announce`, `request`, and the mobile approver), `DIDCommSession::
  send_tsp_document` (so `request_tsp`, so every `VtaClient` trust task on TSP),
  and the two `TspPingSession` probes behind `pnm health`.

  ## The binding is now one module, not one per crate



## [0.38.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.38.0...vta-sdk-v0.38.1) — 2026-09-14


### Fixed

- **webvh**: Key records follow the document's verification-method ids, and a repair for the ones that don't ([#1466](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1466))

* fix(webvh): name a created DID's key records after the document it published

  A key record's id **is** a verification-method id. `save_entity_key_records`
  says so in its own name, and `vta_sdk::did_secrets::select_secret_kid` rule 1
  depends on it: the kid a mediator matches inbound JWE recipients against is the
  record id, on the reasoning that "the DID document decided what the key is
  called".

  Create never read the document to find out. It named the records `{did}#key-0`
  and `{did}#key-1` while the document was whatever the caller or the template
  said — and the `room` and `room-host` built-in templates number their methods
  from `#key-1`. So on every room and every room host this VTA has ever minted:

  - the document's `#key-1` is the **signing** key and the keystore's `#key-1` is
    the **x25519** one. One name, two keys, no error anywhere. Hand the id the
    document publishes to `keys/sign` — the natural thing to do, having read it
    off the document — and the oracle fetches an x25519 record for an EdDSA
    signature;
  - the document's `keyAgreement` (`#key-2`) matches no record at all, so an
    authcrypt message addressed to it finds no local secret. That is the storm.ws
    outage of #337 reached from the other side: there a decorative label
    overwrote the right kid, here the right kid was never stored;
  - `next_fragment_id` was stored as the constant 2, so the DID's first rotation
    allocates `#key-2` — over the id its key-agreement method is already
    published under.

  Room credentials still verify, which is why this stayed quiet: `RoomKeySigner`
  hardcodes `{room_did}#key-1` to match the template, and the public keys line up
  positionally, so the proof names a method that resolves to the key that signed
  it. Everything that addresses a key *by name* is what breaks.

  ## The fix reads the document rather than renumbering the templates

- **pnm-cli**: Anchor TEE bootstrap connect by DID and PCR0 ([#1454](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1454))

* fix(pnm-cli): anchor TEE bootstrap connect by DID and PCR0

  Add mutually exclusive --vta-did and --vta-url targets. Resolve WebVH locally without guessing a URL on failure, preserve the advertised REST endpoint, and reject credentials for a different VTA DID.

  Accept a pinned PCR0 as the online connect trust anchor without requiring the server-generated digest or an opt-out warning. Preserve explicit digest opt-out warnings, conflicting-flag errors, and mandatory offline digest verification.

  Add regression tests for target selection, strict endpoint resolution, credential identity checks, and anchor combinations. Update the PNM quick start and TEE bootstrap guide.



## [0.38.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.37.0...vta-sdk-v0.38.0) — 2026-09-12


### Security

- **resolver**: Refuse did:webvh resolution to non-public hosts by default ([#1448](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1448))


## [0.37.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.36.0...vta-sdk-v0.37.0) — 2026-09-10


### Security

- **keys**: Domain-separate the opaque signing oracle ([#1417](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1417))

The generic signing operation signs an octet string a caller supplies,
  under a key the caller names. Authorization bounds which key signs — by
  context, by the context's signable-keys policy, by the entry's own key
  narrowing — and says nothing about what the bytes will be taken to
  mean. A caller authorized to sign for one purpose could obtain a
  signature that verifies as something else: an assertion in another
  protocol, a token, a proof over a document the principal never saw.

  Payloads the VTA cannot parse are now framed under a domain tag before
  signing, so the signature verifies as a VTA opaque-signing payload and
  as nothing else. This does not make signing arbitrary bytes safe; it
  makes the result unusable outside the domain it was requested in.

  The domain is an argument rather than a blanket prefix because one
  caller must not be framed: the data-integrity proof signer builds bytes
  whose meaning its own specification has already established, and
  framing those again would produce a proof a conforming verifier
  rejects. Each call site now states which case it is in, and the two are
  not interchangeable.



## [0.35.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.34.1...vta-sdk-v0.35.0) — 2026-09-09


### Added

- **rooms**: Cut over to present/0.2 and issue-authority/0.2 ([#1365](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1365))

The consuming half of trustoverip/dtgwg-trust-tasks-tf#415 and #418, unblocked
  by affinidi/affinidi-tdk-rs#784.

  `trust-tasks-rs` 0.19 carries both new spec versions, but this workspace could
  not take it: `affinidi-messaging-sdk 0.22.0` required 0.18, so pinning 0.19 put
  two `trust-tasks-rs` nodes in the graph and broke `vta-sdk` on `expected
  MediatorAcl, found a different MediatorAcl`. TDK #784 moved the messaging family
  to 0.19 and 0.23.0.

  Taking it exposed pins that had drifted apart underneath: `vta-sdk` was on
  messaging-sdk 0.22 while `vta-service` and the e2e tests were on 0.21, and three
  `trust-tasks-rs` versions were resolving at once. All of it is now consolidated:
  the lockfile holds exactly ONE `trust-tasks-rs` and ONE `affinidi-messaging-sdk`,
  where before it held three of each.

  `rooms/keys/present` 0.1 -> 0.2 and `rooms/owner/issue-authority` 0.1 -> 0.2.
  Both 0.1s are retired upstream. Neither is dual-accepted, deliberately: for
  `present`, 0.1's extra members are exactly the two nothing could honour; for
  `issue-authority`, accepting 0.1 means accepting a request with no `validUntil`,
  which is the thing 0.2 exists to refuse.

  The hand-rolled `validUntil` guard in `room_owner.rs` is deleted. 0.2 makes the
  member REQUIRED, so the generated payload types it as a `DateTime` and the
  envelope schema rejects a request without one before dispatch. Same rule, one
  layer up, which is where a shape constraint belongs.

  `every_witnessed_task_round_trips_through_its_generated_types` refused two
  witnesses that had been green for as long as they existed:

  1. The `issue-authority` witness carried no `validUntil` — a chain root with no
     expiry, the exact request 0.2 forbids, and one this service could have sent.
  2. The `present` witness carried `"audience": "did:key:z6MkHost"` — a HOST DID,
     the precise shape #414 reported as impossible to satisfy, since the field
     named the party that had to PRESENT the credential.

  `room_oracle` emitted `membership` and `authority[]` as JSON **objects**;
  `AuthorityPresentation` types both as strings, and the host's opener reads
  base64url or bare JSON text. So the oracle's output could not deserialize at a
  host at all — `rooms/keys/present` had never worked end to end. It went unseen
  because 0.1's response typed `presentation` as an opaque object; 0.2 names the
  shared component, which turned a runtime refusal nothing exercised into a type
  error. The oracle now serialises each credential. That is the first half of
  have caught all three of these years earlier.

- **sdk**: A no-I/O verifier resolves did:peer too ([#1364](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1364))
- **sdk**: The client verifies the replies it receives ([#1341](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1341))

Completes the arc #1334 and #1335 began. Both services sign their responses;
  until now nothing checked one, so the signature was decorative. This is the
  surface that matters most — the CLI, cierge and the services all dispatch
  Trust Tasks through `VtaClient`.

  A reply is bytes off a socket. Nothing else in this path establishes who
  produced them: the transport proves a connection, and over REST not even
  that beyond TLS to a host name. Without the proof an intermediary can
  rewrite an ACL listing, flip a policy decision, or answer for an agent that
  never spoke, and every check downstream passes — because the checks
  downstream are about shape.

  Two checks, and the second is the one easy to omit: the proof must verify,
  **and its proven signer must be the agent this client is talking to**. A
  proof by somebody else's key verifies perfectly well, so skipping the
  binding turns "signed by somebody" into "signed by the agent". The expected
  signer is `ClientIdentity::vta_did`, which the client already holds.

  A client with no identity does not verify, because there is nothing to bind
  against — such a client cannot produce a conforming request either and is
  refused at the agent for a missing `recipient`. A loopback client likewise:
  its sink answers ahead of the transport and returns a value rather than a
  signed document.

  Error documents are exempt, from the specification rather than for
  convenience: `trust-task-error`'s own proof requirement is RECOMMENDED
  (SPEC §8.1), so demanding one would make every conforming refusal
  unreadable, including the ones carrying the reason a caller needs.

  `trusting_unsigned_replies()` is a staging control, not a preference. An
  agent that predates #1334/#1335 sends nothing to verify, so a client
  upgraded ahead of its agent would refuse every answer; this exists so that
  ordering can be chosen rather than endured. It weakens the check to almost
  nothing while set — an attacker who can rewrite a reply can also strip its
  proof — so a present proof is still verified and still bound.

  The resolver is built once per client and shared by clones. A
  `DIDCacheClient` is a cache; one per call would defeat it.

- **persona**: Serve persona/facet — the holder's arrangement of their identity ([#1338](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1338))

Implements the three tasks specified in dtgwg-trust-tasks-tf#405, published
  in trust-tasks-rs 0.18.9.

  A holder who uses this model for a while ends up with twenty profiles, and a
  flat list of twenty is a list nobody reads. A facet is the arrangement over
  them — "Work", "Home", "Play" — and it is agent-scoped, like the pool and
  the profiles it groups.

  **An arrangement, not a container.** Nothing is stored inside a facet, and
  `delete_facet` touches no profile and no attribute. There is no cascading
  form because there is no cascading form of the idea: a grouping that could
  take its members with it is a folder, and a holder who reads it as a folder
  is right to be afraid of it. `releasedFaces` reports what now belongs
  nowhere, which is what a screen needs to say what it will look like
  afterwards. `deleting_a_facet_deletes_nothing_it_named` pins it.

  **Membership lives on the facet.** A `facet_id` on `Attribute` would be the
  obvious alternative and is the wrong shape: `attribute/put` REPLACES, and a
  well-behaved consumer does not hold the values it would have to resend —
  `attribute/list` withholds `sensitivity: high` plaintext unless asked by
  name. It would either request every sensitive value the holder owns to
  perform an arrangement that has nothing to do with values, or send a put
  without one and destroy them.



### Changed

- **sdk**: Move the Trust-Task proof verifier down from vti-common ([#1340](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1340))

Pure move plus re-exports; no behaviour changes. It exists so the next
  change can be small: `VtaClient` needs to verify the responses it receives,
  and the verifier it needs already exists one layer up where a client cannot
  reach it.

  `vti-common` was the right home while services verifying their *inbound*
  requests were the only consumer. A client verifying its *replies* is the
  same operation over the same document shape, and `vta-sdk` is the layer both
  can see.

  **The part worth not duplicating is the verification-method resolver.**
  Resolving one looks trivial and is not: a DID document may name its methods
  absolutely (`did:webvh:…:glenn#key-0`) or relatively (`#key-0`), while a
  proof always names them absolutely, so a resolver accepting only the
  spelling it expects refuses perfectly good documents from conforming peers.
  A second copy would drift, and drift in a verifier means refusing honest
  documents or accepting dishonest ones. Writing that copy is what this move
  avoids.

  Behind a new `proof-verify` feature rather than `client`, because
  `vti-common` takes `vta-sdk` with `default-features = false` and must not
  acquire reqwest to keep verifying. It adds no dependency to `vti-common` —
  that crate already depended on `affinidi-data-integrity` and the DID
  resolver directly. `client` enables it: a client that cannot verify its
  replies is the gap being closed.

  The resolver rides in the feature deliberately. Verification is only as good
  as the party it resolves — a `did:key` signer needs no I/O, and a
  `did:webvh` one, which is what a real agent is, cannot be verified without
  resolving its document.

  Call sites that used the module path (`vti_common::auth::di_proof::…`) now
  use the flat re-export, so there is one canonical path rather than an alias
  to go stale. Two doc comments naming the old location updated with them.

  `cargo clippy --workspace --all-targets` clean; `vta-service --lib` 1063
  passed; `vta-sdk` + `vti-common` suites pass, including the four resolver
  tests that moved with the code.



### Fixed

- **rooms**: A presentation is bound to its presenter — and dtg-credentials 0.6 → 0.9.1 ([#1356](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1356))

* fix(rooms): bind a presentation to its presenter, not to the host

  `pnm-cli rooms --host-did …` could never work. Every request it made was
  refused as `WrongAudience`, and omitting the flag "worked" only by
  skipping the check it exists to perform — so the flag's two states were
  broken and unprotected.

  `audience` is not who a presentation is addressed to.
  `dtg_credentials::authority::verify_chain` compares it to the PRESENTER —
  "the leaf must be presentable by whoever is presenting it" — so it is
  holder binding, and its whole job is to make a captured presentation
  worthless to whoever captured it. Filled with the host's DID it named a
  party no presenter can ever match.

  The value to bind to was already named a few lines away: `RoomSigner`'s
  doc says "a room request is signed by the party the presentation was
  minted for". This passes exactly that. There is no unbound case left, so
  the warning about one goes, and `--host-did` keeps its real job of naming
  the document's recipient.

  ## The spec says otherwise, and that is filed separately

  `rooms/keys/present/0.1` describes `audience` as "the party the
  presentation is for … a host's identifier, normally". The CLI implemented
  the spec faithfully; the spec and the credential library it runs on
  disagree, identically in dtg-credentials 0.6 and 0.7, so it is not
  version drift.

  This changes the CLI to match the verifier rather than the prose, because
  a presentation that cannot verify protects nobody while being wrong in
  the other direction. Which side should move is a working-group question —
  0.7's own notes point at upstream PR #41, "a key-control demonstration at
  invocation, which removes `audience` as redundant" — and is raised there.

  * fix(rooms)!: stop sending `audience` and `nonce` on rooms/keys/present

  Completes the previous commit, which repointed `audience` at the presenter so
  it would at least verify. It should not be sent at all, and neither should
  `nonce`. Both are removed from `rooms/keys/present` by spec 0.2.

  `audience` named the party that had to PRESENT a credential, not the one it was
  addressed to — so a host DID named somebody no presenter can ever be, and the
  host refused every request. That is now moot: dtg-credentials 0.8.0 removed the
  property and made the real rule explicit, which the VTA was already satisfying.
  The leaf grants to the DID this VTA authenticated, and a host refuses a chain
  whose leaf grants to anyone else. Who may present is established, not declared.

  `nonce` was written into the presentation object, which is closed and has no
  member for it — so a caller supplying one got a presentation the host rejects
  as malformed. It could not have been made to work: every signature in a
  presentation is an ISSUER's, never the presenter's, so a challenge inside it is
  unauthenticated and a replay copies it along with everything else. Freshness is
  the request's, via `issuedAt` and the duplicate-execution rule keyed on
  document `id`.

  ## A second live instance, found while doing this

  `rooms/keys/backfill` passed the caller-named host as the audience in
  `vta-service`, exactly as that spec's normative MUST instructed. Every backfill
  this VTA attempted was refused for the same reason. What actually makes a
  caller-named host safe is that the leaf grants to the VTA: naming a host
  transfers no standing. It does hand that host sight of the principal's
  credentials, which is a disclosure rather than an escalation, and the comment
  now says so.

  ## Nothing binds a presentation to a host, deliberately

  A chain is scoped to the ROOM. One rooted in a room confers nothing anywhere
  else, and any host serving that room would honour it — a room may have more
  than one host, and moving between them without reissuing credentials is the
  point. Binding a request to its destination is `recipient` on the document that
  carries the presentation, per SPEC.md §4.8.2, which its proof covers.

- **sdk**: A mock VTA has to sign, now that the client checks ([#1350](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1350))

* fix(sdk): the provisioning probe tolerates an unsigned reply again

  Main has been red since #1341 on
  `a_vta_on_the_previous_provision_version_is_named_before_minting`, and the
  test is right — the behaviour regressed.

  `verify_authorization` asks `trust-task-discovery/0.1` before anything is
  minted, and it is **a diagnostic, not a gate**. Its own module says why:
  refusing to provision a VTA that cannot answer it "would turn a diagnostic
  into an outage, which is the one way this module could be worse than not
  existing". Every failure of the probe is therefore swallowed into `Skipped`,
  except the two findings that name a concrete fix — no grant, and a version
  skew.

  #1341 added a new way for the probe to fail: the reply must now verify. That
  lands in the same catch-all, so an agent that does not sign its replies
  stopped producing *either* finding and produced "could not ask" instead. The
  skew then surfaced where it always used to — as a bare 404 from the mint
  call, naming the version the client wanted and never the one the VTA has,
  which is the exact failure this module was written to replace.

  `trusting_unsigned_replies` is the narrow tool for it, and it is #1341's own:
  a **present** proof is still verified and still bound to this VTA, so a
  rewritten reply is still refused. Only the *absence* of a proof is tolerated
  — which is what an agent predating #1334/#1335 sends, and precisely the case
  that method documents itself for. Every task that is not this advisory probe
  keeps the full check.

  A second test pins the half that matters: a reply carrying a **broken** proof
  must not steer the diagnostic. Without it the change reads exactly like
  "verification was turned off for the probe", and a forged task list would
  prove it had been.

  Also worth recording, because it is how this reached main green: `cargo test
  -p vta-sdk` runs 306 tests, the workspace run runs 741. The failing test is
  in the half a per-crate run does not compile, so "the vta-sdk suite is green"
  was true and insufficient.

  vta-sdk 741/741 under --all-features, and green under the default features CI
  actually runs. Clippy clean.

- **sdk**: The provisioning probe tolerates an unsigned reply again ([#1348](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1348))

Main has been red since #1341 on
  `a_vta_on_the_previous_provision_version_is_named_before_minting`, and the
  test is right — the behaviour regressed.

  `verify_authorization` asks `trust-task-discovery/0.1` before anything is
  minted, and it is **a diagnostic, not a gate**. Its own module says why:
  refusing to provision a VTA that cannot answer it "would turn a diagnostic
  into an outage, which is the one way this module could be worse than not
  existing". Every failure of the probe is therefore swallowed into `Skipped`,
  except the two findings that name a concrete fix — no grant, and a version
  skew.

  #1341 added a new way for the probe to fail: the reply must now verify. That
  lands in the same catch-all, so an agent that does not sign its replies
  stopped producing *either* finding and produced "could not ask" instead. The
  skew then surfaced where it always used to — as a bare 404 from the mint
  call, naming the version the client wanted and never the one the VTA has,
  which is the exact failure this module was written to replace.

  `trusting_unsigned_replies` is the narrow tool for it, and it is #1341's own:
  a **present** proof is still verified and still bound to this VTA, so a
  rewritten reply is still refused. Only the *absence* of a proof is tolerated
  — which is what an agent predating #1334/#1335 sends, and precisely the case
  that method documents itself for. Every task that is not this advisory probe
  keeps the full check.

  A second test pins the half that matters: a reply carrying a **broken** proof
  must not steer the diagnostic. Without it the change reads exactly like
  "verification was turned off for the probe", and a forged task list would
  prove it had been.

  Also worth recording, because it is how this reached main green: `cargo test
  -p vta-sdk` runs 306 tests, the workspace run runs 741. The failing test is
  in the half a per-crate run does not compile, so "the vta-sdk suite is green"
  was true and insufficient.

  vta-sdk 741/741 under --all-features, and green under the default features CI
  actually runs. Clippy clean.



## [0.34.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.34.0...vta-sdk-v0.34.1) — 2026-09-08


### Added

- **rooms**: A VTA mints the credentials that make a room joinable ([#1329](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1329))

* feat(rooms): sign a room's credentials through the key oracle

  The seam the owner tasks need, and the one design question scoping this work
  flagged as its biggest unknown: how a VTA signs AS a room without holding the
  room's key in a way that breaks the property the rooms family rests on.

- **rooms**: The VTA seals records and lists the rooms it can open ([#1326](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1326))

* feat(rooms): the VTA seals records and lists the rooms it can open

  Implements rooms/keys/seal/0.1 and rooms/keys/list/0.1
  (dtgwg-trust-tasks-tf#399), which are the two gaps that made a room UI
  impossible.

  ## seal — the mirror of open

  A client could read a sealed room and not write to one, because sealing needs
  the epoch's storage key and the key never leaves the VTA. Plaintext in,
  ciphertext out.

  It does not write, and does not reach the room's host. The caller presents its
  own authority there. Sealing and being allowed to store are different questions
  asked of different parties — this VTA knows the key and nothing about the room's
  ACL; the host knows the credentials and cannot read a byte. Doing both here
  would make the VTA the party that decides what a room contains.

  ## list — where a roomId comes from

  Every other room task took an identifier the caller already knew.

  It restores each group to answer rather than reading the epoch out of the
  snapshot, because `earliestReadableEpoch` is only knowable by *walking* the
  chain — and a number derived two different ways is a number that will eventually
  disagree with itself.

  Custody, not membership: a room whose Welcome never arrived is absent even where
  a good VMC is held, and a VTA not yet told of a removal still lists a room it can
  open but can no longer write to. A caller MUST NOT read it as authority.

  ## Six census sites, located before writing any code

  The URI constants, ALL_URIS, retry_safety, dispatch, the conformance witnesses,
  and the vta-mcp guard. The last is invisible to a
  `grep TASK_ROOMS_KEYS_CHAIN_0_1` sweep because it classifies by SLUG — which is
  exactly how it was missed on #1320, so it was checked by name this time.

  `seal` is Sensitive there, beside `open`: it is the same exchange run the other
  way, and the one direction where cleartext room material travels INTO the
  oracle. `list` is ReadOnly, named rather than defaulted because what it returns
  is the principal's room membership as key custody sees it.

  trust-tasks-rs moves 0.18.6 → 0.18.7.

- **rooms**: A joined member's agent can read the room's history ([#1320](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1320))

* feat(rooms): a joined member's agent can read the room's history

  The last leg. `rooms/epoch/chain` ([#1314](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1314)) gets the rungs from the room's host to
  the member; this is `rooms/keys/chain/0.1`, which gets them from the member into
  their own VTA — the party that actually opens records for their agent.

  Until now a member who joined read the room's history in their client and their
  agent did not: `rooms/keys/open` resolves from the chain the VTA accrued by
  applying commits, and a joiner's was empty.

  ## The response is the interesting part

  `earliestReadableEpoch` is not a count of what arrived. A rung extends reach only
  if every rung above it is present too, so the number worth returning is the one
  this VTA can only get by walking what it holds. A host serving the same rungs
  could not have answered it — which is why the specification puts it here.

  A rung already held is never replaced, so a redelivery stores nothing and
  reports the same reachability. That is why it is `RetrySafe`.

  ## Five censuses

  Adding a task to `vta-service` owes all of them, and they were done up front
  rather than one CI run at a time: the URI constant, `ALL_URIS`, `retry_safety`,
  dispatch, and the conformance witness. No `vta-mcp` guard verb — this is
  inbound from the principal, like `commit` and `welcome`, not an agent-facing
  verb.

  An epoch outside `u32` is refused rather than saturated: clamping it to
  `u32::MAX` would store a rung under an epoch nobody will ever ask for, which is
  a delivery that reports success and extends nothing.

  trust-tasks-rs moves 0.18.5 → 0.18.6, the release carrying the spec.

- **auth/step-up**: Record a bound approval without elevating the session ([#1316](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1316))

* feat(auth/step-up): record a bound approval without elevating the session

  Closes the compromise #1304 stated and could not avoid: a `release: stepUp`
  approval marked the preview it was bound to AND raised the session's assurance,
  because 0.2's acknowledgement has exactly two statuses — `elevated` was untrue
  and `rejected` was worse, since the approval had been applied.

- **persona**: Serve the claim-type registry ([#1315](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1315))

* feat(persona): serve the claim-type registry

  The agent side of trust-tasks #390, now that trust-tasks-rs 0.18.5 is
  published. Bumps the pin and implements `persona/claim-types/list/1.0`.

  Served from `vta_persona::claim_types` — the same REGISTRY and UNREGISTERED
  that `defaults_for` resolves through — because the task's central MUST is that
  a maintainer serves the table it actually applies. A served table that differs
  from the enforced one is worse than serving nothing: a client would mask and
  gate by one rule while the agent disclosed by another, and nothing would report
  it. The end-to-end test asserts that behaviourally, not by comparison: the
  agent serves `payment.card: stepUp` and then refuses a `payment.card`
  disclosure for want of one.

  `strictness` is carried because §4 rule 3 is not computable without it. The
  orderings come from new MOST_PROTECTIVE_FIRST constants, which are hand-written
  — Rust cannot enumerate variants — so a unit test asserts each agrees with
  `Ord`, the ordering the module actually resolves by. A disagreement would be
  silent and served to every client as the rule.

  `minimumSet` and `oidc` are omitted: both optional, and this agent's table does
  not carry them. Transcribing them at the serving layer would be a second copy
  of data nothing here resolves against.

- **sdk**: Open the rotated DID's mediator account over TSP too ([#1312](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1312))

#1309 left the mediator-account pass DIDComm-only and documented why: the
  mediator's management dispatch (`MessageType::process` →
  `trust_tasks::process`) was `#[cfg(feature = "didcomm")]` and took a
  DIDComm `Message`, so a TSP message addressed to it was filed for pickup
  rather than answered. There was no packet a TSP-only client could send to
  set its own account ACL, over any transport.

  affinidi-tdk-rs#783 added the TSP wrapper. This is its client half, and
  it makes that documented limitation false — which is the point, since it
  would otherwise have quietly outlived the constraint that justified it.

  `acl_setup` gains `set_client_acl_over_tsp`, sending the same
  `messaging/account/update/0.1` task as a TSP Direct message addressed to
  the mediator. Same task, same allow-all ACL, same account key
  (`sha256(did)`), so whichever arm runs the account ends up authorised for
  both transports — the mediator keys its ACL on the DID, not the protocol.

  `rotate_key_over_client` now routes the pass by transport instead of
  skipping:

  - DIDComm available, including dual-transport → the DIDComm arm. It is
    what every deployed mediator understands, so on a VTA offering both it
    is the one certain to be acted on.
  - TSP-only → the TSP arm. Previously skipped, because it had to be.

  Two things it deliberately does not do.

  It never claims delivery. A TSP send resolving `Ok` means the mediator
  accepted the frame, not that it applied the ACL (R1.1), and a mediator
  predating #783 files it silently. The success log says what was *sent*,
  with delivery unconfirmed; a guard asserts the word "opened" never
  appears there.

  It does not wait for a reply. The mediator applies the ACL before
  responding, so a reply carries no information — the same reasoning that
  makes the DIDComm arm log its errors rather than propagate them — while
  waiting for one would stall for the full timeout against a mediator that
  is never going to send it. Against such a mediator this degrades to
  exactly the previous behaviour: the account keeps the `global_acl_default`
  it was created with at authentication.

  Also declares `dep:uuid` on the `acl-setup` feature. It was compiling
  only because another enabled feature happened to supply it, which builds
  in the workspace and fails under `cargo publish`'s isolated verification
  — a class this workspace has been bitten by before.

  Verified across all four relevant feature combinations rather than
  `--all-features` alone. A helper whose only caller sits behind a `cfg` is
  live in one build and dead in the other, and testing the first says
  nothing about the second; that exact miss failed CI on the mediator side
  of this pair an hour earlier.

  Not covered end-to-end: the workspace's transitive test-mediator is
  pinned at 0.20.11 and the TSP management arm ships in 0.22.3, so there is
  no live mediator here to exercise it against yet. The guards pin the
  routing and the honesty of the logging, not the wire exchange.

- **sdk**: One key rotation for every transport, TSP included ([#1309](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1309))

* feat(sdk): one key rotation for every transport, TSP included

  A `needs_rotation` session on a TSP-only VTA could never retire its temp
  did:key: rotation ran over DIDComm, and a VTA that advertises only `#tsp`
  has no DIDComm mediator to run it on. The cold-start temp DID is meant to
  be short-lived, so it stayed indefinitely.

  `acl/swap-key/0.1` is a dispatched Trust Task, and TSP carries the
  Trust-Task surface, so the VTA could already service this — TSP inbound
  reaches `dispatch_trust_task_core`, the same spine DIDComm uses. The gap
  was entirely client-side. Rather than add a third rotation path, this
  collapses the two that existed into one: `rotate_key_over_client` issues
  the swap through whatever transport the client holds, so REST, DIDComm
  and TSP share an implementation and TSP comes free.

  That also closes a divergence. REST rotated with the atomic
  `acl/swap-key`; DIDComm used create-then-delete, minting an entry for the
  new DID while the temp still held the same grant — the over-privilege
  window `acl/swap-key` exists to avoid. The old code said so in a comment
  and deferred it. One entry now exists at every instant.

  What the swap cannot prove is that the new DID can *reach* its mediator,
  and a rotation that commits to an unreachable DID is unrecoverable: the
  temp entry is gone. So the new DID is probed first, while a failure is
  still free. Two things kept separate there, because conflating them is a
  bug:

  - **Reachability** is proven over the transport the caller reconnects on.
    A DIDComm trust-ping against a TSP-only mediator proves the wrong thing
    and fails outright, which would have refused good DIDs on exactly the
    deployments this change is for. The TSP arm probes with
    `TspPingSession`.
  - **The mediator account** is keyed on `sha256(did)` rather than a
    protocol, so one pass authorises both transports — but it is issued
    through the ATM, so it needs a DIDComm mediator and is attempted only
    where one exists. Always best-effort: a closed account costs a dropped
    forwarded reply on the next connect, never a credential.

  Fatality follows need. A REST client never touches the mediator, so
  failing its rotation on one would make `--transport rest` depend on
  DIDComm infrastructure it does not use; there the probe is best-effort.

  Transport selection follows the workspace order — TSP where advertised,
  else DIDComm, else REST — so a dual-transport VTA rotates over TSP.

  Eight source-level guards pin the ordering and the transport matching,
  which live across several functions with nothing type-level holding them.
  They read this file's own source, truncated at the test module so a guard
  cannot match its own string literal. Six were mutation-checked to fail on
  exactly the regression they target; the seventh is redundant with the
  type system, which rejects the substitution outright.

  `docs/02-vta/cold-start.md` described the create-then-delete flow, which
  was already wrong for REST before this change.

  No public API changes: every function this touches is private, and
  `SessionStore::ensure_authenticated{,_didcomm}` and
  `connect_with_transport` keep their signatures. `cargo semver-checks`
  against the merge base reports no required update.



### Documentation

- **persona**: Say "attribute" on screen, not "fact" ([#1319](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1319))

`design-docs/persona-vocabulary.md` translated `attribute` to **fact** for
  everything a person reads. That was wrong in two independent ways.

  It asserts what the model cannot promise. What a holder keeps in the pool is
  self-asserted until a credential backs it, and a face exists so a person can
  choose what to show — an old value, a pinned version, a value overridden for one
  context, or a value that is simply not true. The step-up card said "Approve
  disclosing 1 fact" about exactly that.

  And the word was already spent: `fact` is the VTC ceremony engine's term for a
  *verified* policy input (`vtc-service/src/ceremony/facts.rs`, `Facts` assembly,
  every `.rego`) — very nearly the opposite meaning, in the same product.

  `detail` is the persona audit envelope's own field, `trait` is a keyword,
  `entry` names an entry in a face and `value` is the field inside an attribute,
  so the spec word comes to the screen instead and that row stops translating.
  Truth is carried by the provenance beneath the value, never by the noun.

  - step-up approval card: "1 fact" → "1 attribute" (the string an approver reads
    on their phone)
  - `pnm persona …` help text and `vta-cli-common` printed output: "Your facts:"
    → "Your attributes:", "Fact:" → "Attribute:", and the surrounding guidance
  - `vta-persona` doc comments that define the model in the old word

  Commands, flags, task URIs and wire records are untouched — they always said
  `attribute`. Nothing in `vtc-service/src/ceremony/` is touched; that `Facts` is
  the other meaning.

  vta-persona 88 tests and vta-service persona_trust_task 23 tests pass.



### Fixed

- **sdk**: Finish the rotation test's migration to the Trust-Task binding ([#1313](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1313))

main has been red since #1309, whose own Feature combos failed before it merged.
  Every PR opened since inherits it.

  #1309 moved rotation off a hand-rolled `POST /acl/swap` onto the dispatched
  `acl/swap-key`, and the test file's header already describes that world — but
  one of its four stubs never moved. The request went to an unmocked path and
  404'd.

  Two halves, and the second is why a permissive mock would have been worse than
  the red: the response shape also changed, because `AclEntryResponse` renames
  `subject` to `did` and `scopes` to `allowed_contexts`, so a stub written from
  the Rust field names decodes to "missing field `subject`". A mock matched on the
  path alone would have gone green while exercising neither half. This one matches
  on the document `type` and `payload.currentSubject`, as the correctly-migrated
  `config/show` stub in the same file already does.

  Both halves probed: pointing the matcher at another task type fails, and using
  the old REST field names fails. 24 passed, 0 failed.

- **sdk**: A bare key whose first bytes spell a multicodec prefix is not truncated ([#1308](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1308))

Both key decoders accept two encodings — a 2-byte multicodec prefix followed by
  32 key bytes, or 32 bare key bytes — and told them apart by looking at the
  leading bytes. A bare key is free to begin with any two bytes at all, including
  a prefix's, so such a key had its first two stripped and arrived as 30:
  `InvalidSeedLength`, for a key that was perfectly valid.

  For randomly generated keys that is 3 chances in 65536 (0x8026 Ed25519, 0x8226
  X25519, 0x8626 P256, plus 0xed01 on the public side) — rare enough to read as
  noise, frequent enough to fail CI. It did, on room-host's
  `a_member_without_a_nomination_cannot_claim`, which is what surfaced it. That
  test's fixture is not at fault: it encodes a bare seed, which both functions
  document as supported.

  Length is the only sound disambiguator, because the leading bytes carry no
  information a bare key is obliged to respect. A prefix is stripped only from a
  34-byte input.

  Both directions are pinned. Two tests fail without this change; two more pass
  with or without it and exist to stop the wrong fix — simply not stripping would
  satisfy the first pair and break every real caller.

  These are public `vta-sdk` functions, so the exposure was never limited to the
  test fixture: any caller storing a bare key could hit it.



## [0.34.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.33.0...vta-sdk-v0.34.0) — 2026-09-07


### Added

- **rooms**: A member's CLI surface, driven through the oracle ([#1285](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1285))

Rooms had no CLI. Using one meant writing Rust against `vtc-client` or hand-
  building signed Trust Task documents, which is not a surface an operator has.
  `pnm rooms {create,list,get,put,curate,renew}` is that surface for a member.

  ## Two parties, never confused

  Every command talks to both and keeps them apart: the operator's **VTA** mints
  a presentation (`rooms/keys/present`) and opens sealed records
  (`rooms/keys/open`), and the room's **host** stores the bytes. The credentials
  the presentation is derived from and the group key that opens a record stay
  inside the VTA - this CLI holds neither at any point.

  That makes the CLI the oracle's first real consumer, and it works: a member
  who holds less than an action needs is refused by their own VTA, before
  anything reaches the host, which is the earlier and clearer of the two
  refusals.

  Each command mints its own presentation for exactly the action it performs -
  `read` for list/get, `write` for put, `curate` for curate, `admin` for renew.
  Caching one across commands would mean re-binding it (impossible without the
  VTA) or sending it unbound, which is a bearer token.

  ## Where the pieces had to live

  `vta-sdk` gains `room_present` / `room_open`, because those are calls to your
  own VTA. It cannot gain the room *wire types*: `vti-common` re-exports
  `vta_sdk::acl`, so `vta-sdk -> vti-rooms -> vti-common -> vta-sdk` is a cycle.
  So `vta-cli-common` takes `vtc-client`, which despite its name is the
  host-neutral room client - `room-host`'s own example drives itself with it. A
  second copy of the `rooms/*` wire types in the CLI is exactly the duplication
  that crate deleted.

  `vtc-client` gains `curate_record`, which nothing had implemented.

  ## What it deliberately cannot do

  **Write to a sealed room**: sealing needs the room's group key, and no task
  seals on a caller's behalf. **Issue credentials**: minting a VIC, VMC or VAC
  needs the room's own signing key, which is the owner's - a different party with
  different custody. Both are refused with the reason rather than half-served,
  and `get` translates the epoch-mismatch failure into "a commit has not been
  delivered", which is what it means and not what it reads like.

  Five tests on the two pure decisions: rebuilding a session from what the VTA
  minted (each missing member refused rather than defaulted, a subject binding
  surviving, a non-string chain link refused rather than silently shortening the
  chain), and the pin/unpin tri-state where absence must stay distinct from
  false.

- **acl**: Create an entry already narrowed, rather than narrowing it after ([#1280](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1280))

#1279 left `acl/grant` refusing a capability narrowing and pointing at
  `acl update`, because taking one meant a fifteenth positional parameter on
  `create_acl`. Refusing was honest but it leaves a real window: between the
  grant and the narrowing the entry holds everything its role implies, and a
  subject that authenticates inside that window is authorized by what it found
  there.

  `create_acl` now takes a `CreateAclParams` struct - the shape `update_acl`
  already had - so the narrowing is one more named field rather than a
  fourteenth argument nobody can read at the call site. Test call sites state
  the two or three members they care about and default the rest instead of
  spelling every one to reach the last.

  The rule is the update path's, applied where the entry is born: a name the
  role does not carry is refused rather than dropped, an unknown name is
  refused, and neither leaves a row behind. `pnm acl create --capabilities
  memory-read,room-present` is now the form to prefer, and the agent runbook
  says so.

  Also echoes the stored narrowing from `acl create` and `acl show`, so the
  restriction can be read back from wherever it was set.

- **acl**: Enforce an entry's capabilities, and give an operator a way to set them ([#1279](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1279))


## [0.33.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.32.4...vta-sdk-v0.33.0) — 2026-09-07


### Added

- **vta-sdk**: Make AclEntry and AppStateWrite non-exhaustive ([#1271](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1271))

The last two types the semver report flagged, deferred out of #1270 because
  AclEntry looked like a 68-site migration through security-sensitive semantics.

  It was not. The compiler finds ONE construction site outside vta-sdk. The 68 came
  from a grep that conflated three different types — this wire `AclEntry`, the
  unrelated `vti_common::acl::AclEntry`, and vtc-service's own `VtcAclEntry` — and
  counted every `fn ... -> AclEntry {` body as a literal. The caution was right; the
  arithmetic behind it was not, and the compiler was the census that settled it.

  What the review did earn is the shape of the constructor. Both real fixtures set
  `allowed_keys` deliberately and say why in a comment: `trust_task_decode.rs` uses
  `Some(vec![])` because the empty vec must survive the wire as `"allowedKeys": []`,
  and `conformance.rs` uses a populated vec because only a present value proves the
  member survives under its canonical spelling. On this type `None` and `Some(∅)`
  are OPPOSITE grants — absent reaches every key the entry's scopes reach,
  present-but-empty reaches none.

  So `AclEntry::new` takes subject, role and scopes, and leaves `allowed_keys`
  absent — the meaning an entry predating the member already has. It defaults no
  grant whose empty case is not its neutral case, and the doc comment says so.
  Empty `scopes` has the same shape of hazard (unrestricted for an admin role,
  authorized nowhere for every other), which is why it is an argument rather than a
  default.

- **vta-sdk**: Make the growth-prone wire bodies non-exhaustive ([#1270](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1270))

Sixteen public request bodies gained an `ext` member in #1231 — under a `fix:`
  type, which derives the smallest bump there is — and every consumer building one
  with a struct literal stopped compiling. `vta-sdk` 0.32.4 shipped that as a patch
  release, which a caret requirement takes on a routine `cargo update`.

  `ext` is the framework's extension member (SPEC §4.5.1); these bodies gain
  members whenever the schema revises. So the fix is not to remember the `!` next
  time, it is for the addition to stop being breaking: fourteen of them are now
  `#[non_exhaustive]` with a `new()` taking the members the schema requires. The
  optional members stay public — set them on the returned value.

  Deliberately NOT applied to `AclEntry` or `AppStateWrite`, which the same report
  flagged. `AclEntry` has 68 construction sites, and its own doc comments record
  that `None` and `Some([])` on `allowed_keys` are OPPOSITE grants: absent means
  every key the entry's scopes reach, present-but-empty means no keys at all. A
  generated constructor defaulting that to `None`, migrated mechanically across 68
  sites, is precisely how the narrowest grant becomes the widest — the same class
  of mistake CLAUDE.md already attributes to #746, #769 and #770 on the adjacent
  `allowed_contexts` axis. That one wants per-site review, not a script, and it is
  better done on its own.

  The compiler was a better census than grep: I estimated 19 external construction
  sites and it found 21, across five files including integration tests, which count
  as outside the defining crate for this purpose.

  Two of my own automation passes needed correcting on the way, both worth naming
  because the second was nearly silent: the first brace matcher mis-parsed `//`
  comments sitting inside the literals, and the second dropped the comment attached
  to `authorization_context: None` while filtering out `None`-valued fields. That
  comment records that `authorizationContext` is a member the published schema does
  not define, so a producer cannot send it through the validated transport at all.
  It is restored against the constructor default.

  Breaking, so this wants the minor slot on vta-sdk. #1256's guard will say so if
  the release proposes otherwise.

- **persona**: Move to trust-tasks-rs 0.18 and resolve inline entries ([#1266](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1266))


## [0.32.4](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.32.3...vta-sdk-v0.32.4) — 2026-09-06


### Added

- **persona**: The operator surface, and a preview built to be read ([#1257](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1257))

* feat(persona): SDK wire types and client methods for the persona family

  Twenty-four request bodies under `protocols::persona` and the client
  methods that dispatch them, against the specs merged in
  trustoverip/dtgwg-trust-tasks-tf#360.

  Responses come back as `Value`, as they do for `app-state`: these are the
  shapes a caller must get right to be understood, and a response is read
  by whatever renders it.

  **Hand-written here, generated in the service.** `vta-service` builds
  these payloads from `trust-tasks-rs` directly, because a mirror is a
  second definition of one contract and free to drift. This crate cannot do
  the same: `trust-tasks-rs` is an optional dependency here and the `client`
  feature does not enable it, so a types-only consumer must not be made to
  pull the generated tree in. Two source-level censuses cover the gap —
  `payload_ext_census` and `payload_null_census`.

  **The boundary is in the types.** `LocalProfileEntry` is a separate type
  from `ProfileEntry` rather than the same type with variants unused,
  because the published schema for `persona/local/profile/put/1.0` closes
  its entries to a single `inline` member. A profile built inside a trust
  context has nowhere to name an attribute in the agent-scoped pool. That
  closure is load-bearing rather than incidental, which is why it is
  mirrored as a distinct type instead of a shared one used carefully.

  **Three census exemptions, and why they are not the easy way out.**
  `OverrideValue`, `InlineValue` and `LocalProfileEntry` deny unknown fields
  and carry no `ext`, which `payload_ext_census` flags. Adding one would be
  wrong: the published schemas close all three with
  `additionalProperties: false` and declare no `ext` slot, and
  `trust-tasks-rs` generates them with `deny_unknown_fields` and no `ext`
  for the same reason — so the field would make this crate emit documents
  the VTA's own `validate_payload` rejects. They join
  `IssuedCredentialSummary` in `NO_EXT_BY_DESIGN`, which exists for exactly
  this case: a member of a payload rather than a payload.

  `ProfileEntry` carries `untagged` **and** `deny_unknown_fields`, with the
  variants in reading order, for the reason recorded on the store-side type:
  the clause is the only thing keeping the four forms apart, so a test can
  prove it is working.

- **persona**: The holder's own identity, and a boundary a context cannot read across ([#1255](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1255))

* feat(persona): register the persona keyspace

  Fourth holder store, beside the vault, agent memory and application state.
  It is distinct because disclosure control is its point, and app-state
  promises never to interpret its records — so it cannot host something whose
  whole job is deciding which members may leave.

  Two scopes share the keyspace and the split is a control, not filing: the
  pool and profiles are agent-scoped so the correlation index can see the same
  value presented by two personas in two contexts, which a per-context index
  cannot see by construction.

  BACKED_UP, because a restore without the holder's identity returns an agent
  that no longer knows who its holder is.

  Cascade on DID deletion, with the nuance the per-keyspace enum cannot
  express: only the context-scoped half is DID-keyed. Bindings and contacts
  cascade; the pool survives, because a profile may be bound to several
  personas and deleting one must not destroy facts presented through another.

  * feat(persona): vta-persona crate — models, key layout, correlation index

  The fourth holder store. Distinct from app-state because disclosure control
  is its point, and a store that promises never to interpret its records cannot
  gate what leaves them.

  model.rs carries the shapes the specs made normative. Two choices are
  load-bearing. ProofRung derives Ord so that 'the highest rung this format
  supports' is a max() rather than a hand-written table that can disagree with
  itself. And ProfileEntry::referenced() returns None only for inline entries,
  which is what makes a context-local profile checkable: one is valid exactly
  when no entry references the pool.

  storage.rs builds every key in one place, because the agent-scoped and
  context-scoped prefixes are a security boundary and a call site that formats
  its own key can put a record on the wrong side of it. scope_of() returns
  Option rather than defaulting — a key nobody recognises must not be assumed
  safe to serve a context-scoped caller. Local profiles get their own prefix
  rather than a flag, so a context-scoped scan reaches a space that
  structurally cannot hold a pool profile; a filter is a line of code that can
  be got wrong, an address space cannot.

  correlation.rs is keyed by HMAC over a canonicalised value, so exact-match
  lookup works with no plaintext index over the holder's PII — and prefix and
  substring search are out of scope by construction, which is the trade.
  Canonicalisation sorts object members, or two serialisations of one fact
  would hash differently and the guard would miss the reuse it exists to catch.
  Comparison is constant-time, or an attacker submitting candidates could use
  timing to learn what the holder holds.

  severity() encodes the inversion that is easy to get backwards: a credential
  presented WHOLE correlates more than a self-asserted value, because the
  issuer signature is identical at every verifier, while a derived proof
  correlates less because it differs every presentation. Scoring on provenance
  alone would rank an attested claim safer than a typed one and push holders
  toward the riskier option.

  * feat(persona): pin trust-tasks-rs 0.17.9 and assert the contract in tests

  The persona family is published, so the generated payload types are now the
  contract this crate stores against. Taken as a dev-dependency rather than a
  real one: storage needs none of it, and depending on it only in tests means a
  spec change that lands upstream without a matching change here fails a test
  instead of a production dispatch.

  Two assertions earn their place. The proof and issuedAt constants are how a
  dispatcher learns those were declared REQUIRED, so a relaxation upstream
  surfaces as a failing test rather than as an accepted unsigned write. And our
  ValueType is compared to the published enum on the wire, because a variant
  added upstream without a matching arm here would silently reject a value the
  spec calls legal.

  * feat(persona): attribute store — versions, preconditions, tombstones, indexes

  Read-modify-write is serialised by a process-local lock rather than a CAS,
  following the conclusion app-state reached: there is no reachable multi-writer
  topology, and a CAS would be atomic exactly where the lock already suffices
  while staying non-atomic on the vsock proxy that would need it.

  The version counter is reserved BEFORE the write it belongs to. A crash
  between reserving and writing leaks a number, which is harmless because
  versions are opaque and monotonic and never an edit count. The opposite order
  would reuse one, which is not.

  Index maintenance runs before the record write, deliberately. A crash then
  leaves an index entry with no record — a false positive in the correlation
  guard — rather than a record with no index entry, which would read as a false
  ALL-CLEAR. Over-warning is recoverable; under-warning is the failure the
  guard exists to prevent.

  A tombstone is not a live record, so expectedVersion 0 succeeds over one and
  the new record takes a later counter value. A repeat delete returns
  existed: false and takes NO version: had it taken one, every consumer
  watching the store would see a change that did not happen and delete could
  not be safely retried — asserted by a test that measures the counter either
  side.

  correlation_count returns a count and never identifiers, because returning
  them on a write would disclose the holder's other compositions to whatever
  tool made it.

  * feat(persona): profiles, resolution, and the reverse index

  put_profile validates every reference before taking a version, so a refused
  write consumes nothing, and refuses the whole composition on a dangling
  reference — a partially-resolved profile would disclose less than the holder
  composed and tell them nothing about it.

  The reverse index drops its old edges before adding new ones. Without that an
  attribute removed from a profile keeps a stale referrer, and its delete is
  refused for a reference that no longer exists.

  An override replaces value and label only; provenance is inherited. A pin
  naming a version the store no longer holds resolves stale with no value
  rather than silently serving the current one, which would defeat the entire
  point of pinning.

  Deleting a profile leaves the pool untouched. A profile references rather
  than owns, so removing a composition destroys no facts — the asymmetry with
  attribute deletion, where removal does change what compositions present.

  **Fixes a real serde defect the tests caught.** ProfileEntry is untagged, and
  untagged tries variants in declaration order while serde ignores unknown
  fields — so the permissive Ref variant was matching {ref, override} and
  {ref, pinVersion}, silently degrading an override into a live reference and a
  pin into an unpinned one. A disclosure changing behind the holder's back.
  deny_unknown_fields is not available on a variant, so the fix is declaration
  order with Ref last, documented at the enum and pinned by a test.

  * feat(persona): bindings — the push across the context boundary

  Setting a binding is the moment a composition crosses from agent scope into a
  context, and the crossing has a direction: the holder pushes a materialised
  projection down, and a context never pulls.

  MaterialisedClaim is a distinct type from ResolvedClaim rather than the same
  one with a field left empty. The difference IS the security property — a
  function handed a MaterialisedClaim cannot obtain a pool identifier, so no
  future edit leaks one across the boundary by forgetting to clear it. The
  compiler enforces what a reviewer would otherwise have to notice. Asserted on
  the serialised bytes, because what crosses the boundary is what was written.

  rematerialise() keeps 'edit once, everywhere' working without opening a read
  path: it is a write initiated ABOVE the boundary, never a pull from below.

  Binding to a missing profile is refused rather than written — a binding that
  appears configured and presents nothing is a failure the holder discovers
  from the other side. Clearing is a first-class state, not an absence: a
  persona with no profile is legitimate and common.

  A second persona on one profile is counted and returned, because that act
  makes them the same person by construction and no later narrowing undoes it.
  A count, not identifiers — the association between the holder's personas is
  exactly what an attacker wants.

  BindingSummary is what a context-scoped caller may learn: whether bound, the
  label, a claim count. It has nowhere to put a value, which is the point.

  * feat(persona): contacts — revisions, diffs, and reference-counted retention

  A contact is what a peer disclosed, appended as a revision and never
  overwritten. An address book that silently replaces a payment address is a
  phishing surface; one that reports what changed and when is a defence — which
  is what changed_claims and has_unreviewed_change exist for. A revision
  history nobody is shown is an archive, not a defence.

  Keyed on (context, subject, knownByPersona): the same peer met through two
  personas is two contacts. Collapsing them would correlate the holder's own
  personas inside their own address book, which is the one place nobody would
  think to look for that linkage.

  The diff counts a claim that VANISHED as changed. A diff reporting only
  mutations stays quiet when a peer stops disclosing their payment address,
  which is exactly when it should speak up.

  A reaped revision returns Gone, never NotFound. A caller comparing a current
  value against history must tell 'never existed' from 'no longer kept' —
  only the second means their comparison is unsound rather than mistaken, and
  collapsing them lets a producer conclude 'nothing changed' from an absence
  that means the opposite.

  Retention counts references rather than days. A revision cited by a
  disclosure record is evidence of what the holder was shown before they
  presented; a flat TTL would delete it precisely when it mattered. Deletion
  reports what it retained, because an incomplete erasure the holder believes
  is complete is worse than one they know about.

  The outgoing revision is archived BEFORE the new one lands, so a crash leaves
  a duplicate rather than a gap — and a gap in a history that exists to prove
  what changed is worse than a repeat.

  * feat(persona): the disclosure record, and the caller retention was built for

  Append-only, and written BEFORE the artifact is returned. A crash between
  signing and recording would release data the holder could never afterwards
  discover they had released; recording first can only produce a record of a
  disclosure that did not happen, which is a false positive they can
  investigate. One of those is recoverable.

  Records name claim TYPES and rungs, never values. Re-storing the values would
  double the exposure the record exists to describe, and put a second plaintext
  copy of the holder's data in a structure whose whole purpose is to be read
  later. The rung is recorded because the same claim type at two rungs is two
  very different disclosures.

  contexts_reached_by() pays the debt the scope split incurred. Putting the
  pool above the context boundary bought a correlation check that sees across
  contexts; the cost is that a holder can no longer tell from one context where
  a fact has gone. This answers it directly.

  record_disclosure cites the contact revisions a disclosure relied on — the
  caller reference-counted retention was built for, and until now had none.
  Citation happens after the record lands: a citation with no record retains a
  revision nobody needs, while a record with no citation would let the evidence
  behind it be reaped. Only one of those loses something.

  * feat(persona): task URIs and retry-safety classification

  Adding the 24 URIs to ALL_URIS made every_uri_is_classified fail until each
  was classified, which is the census working: a task cannot join the catalogue
  without someone deciding what a lost reply costs it.

  Writes are Keyed following the app-state precedent — without a precondition a
  replay writes twice and bumps the counter twice, so a watcher sees a change
  that never happened. Deletes are RetrySafe because they converge: a repeat
  finds a tombstone, returns existed: false, and takes no counter value.

  Two entries are worth reading twice. disclosure/preview looks like a read and
  is Keyed, because it mints the single-use token present consumes — a replayed
  preview hands out a second authorisation to disclose. And disclosure/present
  is Keyed because a replay is a second release of personal data to a third
  party and a second permanent record of it: the one task in this family where
  a lost reply must never be retried blind.

  * feat(persona): the authorization boundary, enforced and pinned by census

  The pool and profiles are agent-scoped; bindings, contacts and disclosure
  records are context-scoped. Nothing inside a context may read the pool. That
  is a rule about direction rather than a permission — an access-control failure
  over a readable pool discloses everything, while a pool no context can address
  has nothing to disclose.

  The gate is require_super_admin (Admin AND unrestricted scope), not a role
  check. A guard written as 'is this caller an administrator' PASSES for an
  administrator scoped to a single context, who would then read and write
  identity data belonging to every other one. vti-common's own act_scope docs
  warn about the same edge from the other side: an empty context list means
  unrestricted for Admin and nothing at all for every other role, so a call site
  testing is_empty() without the role gets one of the two backwards. Both halves
  are asserted.

  REACH classifies all 24 tasks and is exhaustive by test, so a task cannot join
  the family without someone deciding which side it is on — and an unknown URI
  is refused rather than defaulted, because defaulting to Context is exactly how
  a pool read becomes reachable from inside one.

  The test that matters is a_context_scoped_admin_is_refused_every_holder_task:
  it iterates every holder-only task and asserts an admin scoped to ctx-work is
  turned away. That is the conformance witness the design asked for, and the
  test that would have caught the trap.

- **rooms**: A VTA joins a room, keeps up, and opens what it holds ([#1250](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1250))

Implements rooms/keys/{key-package,welcome,commit,open} - the delivery
  flow specified in dtgwg-trust-tasks-tf#355 and the decryption oracle from
  #349, on the custody layer from #1248. This is the piece that makes a
  data room readable by an agent that never holds a key.

  Four tasks, four different gates, and only one is a capability. The
  delivery three are inbound - a room's owner reaching this VTA - and an
  ACL of ours has no opinion about who a room's owner is. commit in
  particular is authorized INSIDE the group: MLS authenticates the
  committer as a member of the group we already hold, and a list we kept
  would be this service deciding who may commit to a room it is not part
  of. Only open is our own principal's agent asking us to decrypt, which is
  what a capability is for - RoomOpen, registered upstream in #351.

  The invitation is what makes a Welcome acceptable. A Welcome carries a
  group's secrets, so anyone able to reach a VTA could otherwise push group
  state into it. Joining a room is already a two-party act and the VIC is
  already the consent artefact; this is where that stops being ceremonial.
  Five checks, none optional - it parses as an invitation, its proof
  verifies, the issuer is the room, the subject is us, and it is live and
  unspent - and dropping any one leaves a way in. VerifiedInvitation is
  constructible only by the verifier, so a caller cannot reach consumption
  with something nobody checked.

  The invitation is consumed only AFTER the join succeeds. Burning it on a
  Welcome that then failed to process would strand the member: invitation
  spent, not in the room.

  Joining twice is refused rather than merged. Two group states for one
  room is a condition nothing downstream can resolve - open has no way to
  choose, and choosing wrong returns 'did not open' for a record the member
  can plainly see.

  open reports which epoch the VTA holds when a record is sealed under a
  later one. A member who missed a commit is stuck at their last epoch, and
  the raw symptom is 'this record does not open', which reads like
  corruption; naming the epoch turns it into 'a commit has not been
  delivered', which an operator can act on.

  Two keyspaces, both Cascade on DID deletion: room_groups holds group
  secrets and belongs at the same protection level as the key store, and
  room_invitations outlives the groups it admitted - while the member
  exists, a consumed invitation MUST survive leaving a room, or the same
  invitation would work twice.

  Four censuses had something to say. The MCP guard, where open and welcome
  are Sensitive (plaintext out, key material in) while key-package and
  commit are ordinary mutations. Retry safety, which produced four
  different answers and is the better for it: open is ReadOnly, commit is
  RetrySafe because the spec made replay a no-op precisely so delivery
  could retry, and key-package and welcome are Keyed - one leaves a second
  private half behind, the other cannot tell a lost reply from a completed
  join. Then the conformance witnesses and the namespace list.

  trust-tasks-rs 0.17.8 landed mid-build carrying #351, #354 and #355, so
  all four request types are generated rather than hand-written.

- **rooms**: The presentation oracle, so an agent never holds its human's credentials ([#1247](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1247))

Implements rooms/keys/present/0.1. The data-rooms design turns on a member
  equipping their agent with strictly less than they hold - a chain one link
  longer, conferring read for four hours, bound to one host - and nothing
  minted one. A member wanting to give an agent access had two options: hand
  over their own credentials, which is the outcome attenuation exists to
  prevent, or mint an attenuation by hand, which nobody does.

  So the agent asks, and the VTA mints. The VTA already holds the member's
  keys and is already in their trusted computing base; a host is not, which
  is why the host only ever sees the result.

  Four things a caller cannot obtain by asking, and each closes a way this
  could have quietly become the credential hand-off it replaces:

    More than the principal holds fails in attenuate, which refuses to
    widen - not at a policy check somebody could forget to write.

    A presentation covering everything is unreachable: action is required
    and exactly one action is conferred.

    A presentation made out to somebody else is unreachable: the leaf grants
    to the DID the transport authenticated, never one named in the payload.
    One minted for A is worthless to B even if B obtains it, because the
    presenter binding refuses it on the far side.

    A long-lived leaf is unreachable: the lifetime is a constant, not a
    request parameter. A caller that could ask for a year would be asking
    for the standing credential the oracle exists not to hand over.

  Gated on Capability::RoomPresent - registered upstream as roomPresent in
  dtgwg-trust-tasks-tf#351 - and deliberately not on Sign. An agent that may
  ask for a scoped, audience-bound presentation is not thereby an agent that
  may sign anything at all with its principal's key, and gating an oracle on
  the generic signing oracle grants strictly more than the task needs.

  The credentials are found by issuer, because a room issues its own - the
  same property the host verifies against, so a credential that would not
  verify there is not one this will present. Two authority credentials from
  one room is refused rather than resolved: picking the broader one hands
  out more than necessary, picking the narrower produces a presentation that
  fails at the host for reasons the caller cannot see.

  Five censuses had something to say, and all five were right. The
  conformance witness. The retry-safety classification - RetrySafe, because
  the oracle stores nothing and a retry mints a second leaf conferring
  exactly what the first did, on the same expiry; keying it would buy a
  dedup record against a harmless duplicate at the price of failing a retry
  the caller needs. The MCP guard, where it joins 'authority, moved' beside
  vta/credentials/issue: an MCP host approves a tool, so a blanket vta_call
  approval must not silently cover minting a presentation over its
  principal's standing. And the canonical-namespace list, which gains
  spec/rooms/ for exactly one URI - most of that family is a host's surface,
  and this is the one member a VTA serves.

- **rooms**: Data rooms end to end — storage, dispatch, verification, MLS, and a host ([#1237](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1237))

* feat(rooms): the data-room storage layer

  A data room is a shared space whose access is governed by credentials the
  room itself issues. This lands the storage and its invariants; the
  Trust-Task dispatch that authorizes operations follows once rooms/* is
  published in the registry (trustoverip/dtgwg-trust-tasks-tf#346) - the
  dispatcher refuses a URI the published registry has no schema for, and
  growing the unspecced allowlist is the wrong fix.

  Written first so that the dispatch layer is a thin wrapper over settled
  behaviour rather than a place where storage decisions get made under time
  pressure.

  The row deliberately carries an owner, a visibility, an epoch and a
  retention period, and NO member list. Not omitted for now - there must not
  be one. The moment this service keeps a roster and consults it, three
  things stop being true at once: the room can no longer move to another
  host without reissuing credentials, this service becomes part of the
  room's membership definition, and a room whose contents we cannot read
  acquires a member list we can.

  Invariants enforced in the store rather than trusted to callers, each with
  a test:

  - An open room refuses ciphertext and a sealed room refuses cleartext, so
    a tier promise cannot be broken by a caller passing the wrong shape.
  - A private room refuses a recorded author: on that tier authorship
    belongs inside the sealed body where only members can read it.
  - A record sealed under a stale epoch is refused, because a reader holding
    the current key could not open it.
  - An epoch advances by exactly one. A gap would leave records sealed under
    an epoch nobody holds a key for; a repeat would let a removed member's
    key open material written after their removal, which is the whole point
    of advancing.
  - Versions are monotonic per room, not per record - one comparable number
    is what a sinceVersion watermark needs. A conflict carries the current
    version so a caller need not re-read, because between a bare rejection
    and the re-read the record can change again.
  - A listing returns tombstones to a watermark caller. Without that a
    puller learns of every create and update and never of a delete, so
    retracted records resurrect on its next full rebuild.
  - Retract and purge are separate verbs: a tombstone keeps the key, version
    and epoch so sync converges and the audit chain holds, and erasure is a
    distinct, higher-trust act.

  Keyspaces registered in ALL and BACKED_UP - the two must partition ALL
  exactly - with the census count moved to 27 and the matching AppState
  fields opened, so the documented ALL-matches-AppState invariant stays
  true rather than merely passing a length check.

- **vta**: Implement vta/credentials/list, and check the vault/credentials family ([#1235](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1235))

* feat(vta): implement vta/credentials/list, and check the vault/credentials family

  `vta/credentials` served `issue` and `revoke` and nothing else, so an issuer
  could not ask its own agent what it had issued. The `credentialId` that
  `revoke` is keyed on is returned exactly once, in the `issue` response; a
  caller that did not record it at that moment could not recover it at all.

  Specified upstream as `vta/credentials/list/0.1`
  (trustoverip/dtgwg-trust-tasks-tf#342). This implements it — a read over
  records that already exist. `IssuedCredentialRecord` carries the id, holder,
  both instants and the revocation instant and reason, and revocation is a
  tombstone rather than a delete, so a revoked credential is still there to list.
  No new storage.

  Bodies are never returned. `vault/list/0.1` states the rule this follows —
  list enumerates, release uses — and `summarise` is the one place the projection
  happens, so "a summary never carries the credential" is enforced rather than
  remembered. `status` is derived at read time with `revoked` beating `expired`:
  reporting a revoked credential as merely expired would hide that somebody
  acted, and a stored status is wrong one second after it is written.

  Gated on `require_manage`, not the Admin-plus-step-up its mutating siblings
  use. An operator who may read the ACL and the policy set may read what their
  own agent issued — same category of question — and a step-up that fires on
  every page of a list is one people learn to clear without reading. The read is
  audited anyway: "who enumerated the issuance log" is what an incident review
  asks, and nothing else would record it.

  ## Bumping trust-tasks-rs to 0.17.4 surfaced the vault/credentials family

  Those eight URIs have been dispatched since before they had a specification.
  Specifying them (#338, shipped in 0.17.4) made them *published*, which is what
  finally let the conformance sweep see them — and it found two real defects in
  shapes that had never been checked against anything:

  - **`ReceiveBody` serialized `credentialBase64: null`.** `#[serde(default)]`
    without `skip_serializing_if` leaves an unset member as `null`, and the
    schema's `oneOf` counts a null member as *present* — so the body matched
    neither branch. Same defect class as the sibling registry's
    `payload_null_census`.
  - **`force` was accepted by four verbs that ignore it.** `CredLifecycleBody`
    was shared across archive, unarchive, delete, restore and purge, but only
    `delete` reads `force`. A caller asking for something stronger than the verb
    it named got the weaker thing and a success. `delete` now has its own body;
    the other four refuse the member, as their schemas always said they should.

  Three debt ratchets moved in the right direction as a consequence, each
  discharged by specification rather than deletion: eight entries out of
  `UNSPECCED_DISPATCHED_URIS`, one out of the producer-payload census's
  `UNPUBLISHED` list (so that payload is now validated rather than skipped), and
  vtc-service's bound-URI count from 12 to 4 — what remains is the four
  *secrets*-store lifecycle verbs, which still have no spec.

  ## Tests

  `page_rows` is split out of `list_issued` and unit-tested because the cursor is
  where a bug hides: it is the last storage key of the previous page and
  resumption is strictly after it, so a credential issued mid-walk cannot shift a
  window and skip a row nobody has seen. That case is a test. So are the status
  precedence, an unreadable expiry reading as active rather than expired, and
  that a serialized summary contains no credential.

  `IssuedCredentialSummary` is the census's first `NO_EXT_BY_DESIGN` entry: it is
  a list row rather than a payload root, and its published schema declares no
  `ext` slot, so adding the field would make this crate emit documents the schema
  rejects — the inverse of the defect that census exists to catch.



### Fixed

- **sdk**: Accept the `ext` member every payload schema declares ([#1231](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1231))

SPEC §4.5.1 gives every Trust Task payload an `ext` slot, and the published
  schemas declare it — `acl/list/0.1` lists `ext` among its properties, as do
  `policy/list/0.2`, every `vta/memory/*` body, `app-state` writes, config show
  and patch, and both credential-issuance bodies.

  Sixteen `deny_unknown_fields` structs had no field for it, so a producer doing
  exactly what the schema permits had its whole document rejected:

      malformed request: payload parse: unknown field `ext`, expected one of
      `role`, `scope`, `direction`, `subjectPrefix`, `pageSize`, `cursor`

  Seven sibling structs already carry `ext`, with the reasoning written out on
  each; this completes that work rather than starting it. `deny_unknown_fields`
  stays: carrying `ext` explicitly is what keeps a *typo* refused, which is the
  guard that clause was there for, while letting through the one member the spec
  says is always allowed.

  Found from a browser-based VTA management console: its Access and Policy panes
  died outright, and the operator was shown a parse error naming a field the
  spec had told the client it could send. Nothing caught it earlier because
  whether a caller trips this is decided entirely by whether it populates `ext`
  — the conformance table exercises the members its fixtures set, and this
  defect lives in the member they leave unset.

  So the guard is a census over the source rather than another fixture:
  `payload_ext_census.rs` fails on any `deny_unknown_fields` type under
  `protocols/` that carries no `ext`, with an exceptions list that has to state
  a reason. Verified to fail by reverting one struct.



## [0.32.3](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.32.2...vta-sdk-v0.32.3) — 2026-09-01


### Fixed

- **provisioning**: Say which side is out of date, and check authorization before minting ([#1220](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1220))

An operator ran OpenVTC's setup wizard against a VTA and got:

      X Provision integration DID + admin credential — trust task failed
        [unsupportedType]: unsupported type:
        https://trusttasks.org/spec/provision/integration/0.3

  with a green tick on the row above it. Two things were wrong — no ACL grant
  for the setup DID on the VTA they had reached, and it was not the VTA they
  meant — and the run reported neither. It took an hour and a wrong diagnosis
  before anyone suspected the VTA rather than provisioning.

  Every fact needed was already on hand. The VTA was serving
  `provision/integration/0.2` two lines further down the dispatch table it had
  just failed to match. The wizard held the VTA's DID and the setup DID. Nothing
  put the two together, and the message that did reach the operator said only
  what could not be done.

  **The rejection now names what it can do.** `method_not_found` compares the
  unknown URI's family against `dispatched_uris()`; a family this VTA serves at
  another version is `unsupportedVersion` — SPEC's code for exactly this, "the
  consumer recognizes the type but not at this MAJOR.MINOR" — carrying the
  served versions in `message` and in `details.servedVersions`. A family it does
  not serve stays `unsupportedType`. Both now carry `details.requestedType`,
  because the framework puts the rejected URI only in prose and a client should
  not have to slice a sentence to recover it. Derived from the dispatch table,
  not a second list: a migration hint naming a version the VTA does not serve is
  worse than no hint.

  This half only helps the next skew, since the VTA that produced the bad message
  is by definition the old one. The other two halves help now.

- **vta**: Keep not-found, conflict and gone typed across the Trust-Task boundary ([#1219](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1219))

`pnm approvals list` failed on a VTA that had never had an approval rule:

      Protocol error: trust task failed [taskFailed]:
      task failed: not found: policy `approvals` not found

  A VTA with no approval rule has no `approvals` policy row — that is the
  shipping default, and the CLI is written for it: `load()` maps a missing
  row to an empty model. The arm could never fire.

  The Trust-Task framework defines no `notFound` / `conflict` / `gone`
  standard code, so `app_error_to_reject` sent all three out as `taskFailed`
  with `details: None`. The SDK had nothing to key on and fell through to
  `VtaError::Protocol(String)`, so the `Err(VtaError::NotFound(_))` arm in
  the approvals CLI was dead code on the only transport that surface uses
  (it is Trust-Task-only; no `/policies` REST route exists).

  The blast radius is the whole surface, not just `list`: every `pnm
  approvals` subcommand reads the row through the same `load()`, `require`
  included. Since `require` must read before it writes, the *first* rule was
  uncreatable — DTTE could not be configured on a fresh VTA at all.

  REST keeps this distinction in an HTTP status (`from_http`) and DIDComm
  protocol-messages keep it in a problem-report code (`from_problem_report`).
  The Trust-Task path was the only one that lost it, against the workspace
  rule to preserve type information across every transport.

  `taskFailed` remains the correct wire code — there is no other. The
  discriminator goes in `details.reason`, the channel the consent gate
  already established for exactly this reason, with the values defined once
  in `vta_sdk::protocols::trust_task_reject_reasons` so both sides derive
  from one definition. `VtaClient::trust_task_error` maps them back to
  `NotFound` / `Conflict` / `Gone`.

  Fixing `Conflict` alongside `NotFound` also restores the CLI's
  suggest-the-fix guidance, which switches on the typed variant.

  A `taskFailed` with no `details` stays `Protocol` — that is both a genuine
  failure and the shape an older VTA emits, so a new client does not misread
  every pre-upgrade failure as typed. Against such a VTA the workarounds are
  `pnm policy list` or the offline `vta approvals list`, both documented.



## [0.32.2](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.32.1...vta-sdk-v0.32.2) — 2026-08-29


### Fixed

- **vta**: Answer provision/integration under the version the body was rendered in ([#1202](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1202))

#1147 made 0.3 the only provision-integration version the DIDComm router
  accepts, and #1200 moved the client dispatch sites onto it. The reply's
  *type URI* stayed behind. `result_uri_for` tested for one version and fell
  through:

      if request_uri == CANONICAL_PROVISION_INTEGRATION_0_2 {
          CANONICAL_PROVISION_INTEGRATION_0_2_RESULT
      } else {
          CANONICAL_PROVISION_INTEGRATION_RESULT   // 0.1, for everything else
      }

  so 0.3 — the only URI that can now reach the handler — took the `else` arm.
  `CANONICAL_PROVISION_INTEGRATION_0_3_RESULT` was declared and never read.

  Two lines apart in `handle_provision_integration`, the result URI comes from
  `result_uri_for` and the body from `response_body_for_version`. The body was
  rendered 0.3; the URI said 0.1. Every DIDComm provisioning reply went out as
  a `digestMultibase` body labelled `provision/integration/0.1#response` — a
  message that cannot satisfy the schema it names, because 0.1's response
  requires a bare-hex `digest` and closes with `additionalProperties: false`.
  `ProvisionIntegrationResponse` has carried `digest_multibase` and no `digest`
  since #1147, so under that label the reply was unserveable by construction.

  Nothing in this workspace noticed, because both halves were wrong the same
  way: `provision_integration/didcomm.rs` computes the reply type it waits for
  with the same `result_uri_for`, so the Rust client asked for `0.1#response`
  and the server sent `0.1#response` and they agreed. It takes an independent
  client to see it — the browser wallet reads the URI from the trust-tasks
  registry bindings, expects `0.3#response`, and rejects the reply. What the
  operator sees is a provisioning run that has fully succeeded — bundle sealed,
  admin rolled over, secret written — reported as a failure, with the whole
  successful response body quoted back inside the error. The holder discards a
  bundle the VTA has already committed to.

  `result_uri_for` now resolves through `ProvisionSpecVersion`, which grows the
  two halves a reverse map needs: `ALL`, and `from_request_uri` as a search over
  it rather than a hand-written second table. This is the same correction
  `is_v0_1` already carries — a predicate about one version has to name that
  version, because a fall-through arm silently claims every version nobody has
  written yet. An unrecognised URI resolves to `CURRENT`, which is what
  `response_body_for_version` renders it as, so the label and the body agree
  even on the branch the router cannot reach.

  The router now dispatches on `CURRENT.request_uri()` instead of the 0.3
  constant, so the URI it accepts, the URI the handler answers under, and the
  URI the clients send are one knob rather than three that have now twice been
  moved separately.

  Guards, at the level that can actually catch this: asserting
  `result_uri_for(0.3) == 0.3#response` alone would pin the symptom, so the new
  tests assert the rule over `ALL` — every version's result URI is its request
  URI plus `#response` (SPEC.md §4.4.1), and `result_uri_for` agrees with the
  version the request URI names. Both fail on the old implementation, naming
  V0_3. The test they replace asserted the fallback *was* 0.1 and called the
  branch "unreachable in production, the router only advertises 0.1 and 0.2" —
  true when written, false since #1147, and it pinned the defect in place.

  Also corrects three comments that outlived their subject: the enum doc stopped
  at 0.2, `response_body_for_version` still named the removed `digest`, and the
  handler still described a "legacy FPN URI" retired several releases ago.



## [0.32.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.32.0...vta-sdk-v0.32.1) — 2026-08-29


### Fixed

- **sdk**: Dispatch provision/integration 0.3 on every transport, not just REST ([#1200](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1200))

#1147 cut provision-integration over to 0.3 and removed 0.2 outright — 0.2
  requires a bare-hex `digest` and forbids the `digestMultibase` 0.3 requires, and
  both close their response with `additionalProperties: false`, so no single
  response satisfies the two. The server moved, the REST runner moved, and the
  response-parsing side moved. The other three dispatch sites did not:

  | site | asked for |
  |---|---|
  | `provision_client/runner_tsp` | `0.2` (trust-task spine) |
  | `provision_client/runner_didcomm` ×2 | `0.1` (DIDComm protocol message) |
  | `client/bootstrap` DIDComm arm | `0.1` |

  Each held its own literal, and each was correct on the day it was written — TSP
  and DIDComm genuinely addressed different versions of this operation before the
  cut-over collapsed them onto one URI. So nothing looked wrong, and nothing
  failed in CI: both halves were internally consistent. What shipped is a VTA that
  can only be provisioned over REST. Every TSP and DIDComm attempt returns

      trust task failed [unsupportedType]: unsupported type:
      https://trusttasks.org/spec/provision/integration/0.2

  against a VTA that is otherwise healthy — and it surfaces as a `PostAuthFailure`
  *after* auth succeeds, so the runner reports it as terminal and never falls back
  to the REST leg that would have worked. OpenVTC's setup wizard prefers TSP, so
  this is every fresh OpenVTC install.



## [0.32.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.31.1...vta-sdk-v0.32.0) — 2026-08-29


### Added

- **sdk**: Any DID that names a key may sign a Trust Task ([#1193](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1193))

A Trust Task proof could only be made by a `did:key`. That was never a policy
  anyone chose — it was the shape of two helpers, and it meant a provisioned
  integration could not dispatch any of the 210 proof-requiring Trust Tasks, over
  any transport, because every DID this workspace provisions is a `did:webvh`.

  The rule is now the obvious one: **any DID that can name a key may sign**. The
  DID method is not the authorization; resolving the verification method and
  checking the signature is. `did:key:z6Mk…#z6Mk…`,
  `did:webvh:<scid>:example.com:glenn#key-0` and `did:web:example.com#key-1` are
  all ordinary holders.

  What actually stood in the way:

  The signer took `(holder_did, private_key)` and *derived* the verification
  method as `<did>#<multibase>`. That derivation exists only for `did:key`, whose
  key is its identifier — a `did:webvh` document decides what its keys are
  called, so nothing can guess `#key-0`. A signer that takes only a DID
  structurally cannot serve any other method. `HolderKey` now carries the
  verification method; `HolderKey::from_did_key` keeps the derivation for the one
  method that has one, and refuses to invent one for the others.

  The verifier used `DidKeyResolver`, which refuses everything else.
  `TrustTaskVmResolver` resolves `did:key` locally and any other method through
  the configured DID cache, matching a proof's absolute `verificationMethod`
  against a document that may name it relatively. It is hoisted from the
  equivalent the VTC already had for credential verification.

  `ClientIdentity` gains `verification_method`, and `connect_didcomm_bundle{,_on}`
  build an identity from the bundle's own Ed25519 `SecretEntry` — whose `key_id`
  *is* the verification method the DID document publishes, so nothing is guessed.
  Those constructors passed `identity: None` deliberately; that reason is gone.

  Every verifying call site now takes a resolver: the VTA's dispatch spine, REST
  login, step-up and consent; the VTC's dispatch, REST login and relationships.
  Threading it is the half that makes the signer change real.

- **device**: Let a device correct its display name on the heartbeat ([#1191](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1191))

`displayName` was written exactly once, at registration, and nothing in the
  device family could change it. `device/register` is intentionally not
  idempotent — a binding hangs off the caller's ACL entry, one per DID, and a
  second claim is refused with `device/register:alreadyRegistered` — so a
  renamed machine, or an install moved to another profile, kept announcing a
  name that no longer identified it. The spec is explicit that `displayName`
  exists "to help a human pick their own laptop out of a list", which is the
  thing that degrades.

  Heartbeat is where the spec already puts metadata drift: `platform` is
  defined there as "updated platform descriptor if it changed since
  registration". `ext` is the slot it provides for the rest, so a device now
  sends `org.openvtc.device-name: { displayName }` and the VTA applies it.

  Nothing about the register refusal moves. The binding, its `deviceId` and
  its `registeredAt` are untouched, no new binding can be claimed this way,
  and the entry `version` does not bump: a rename is metadata, and the spec
  forbids `displayName` being used as a security input by anything that
  renders it, so no policy decision can turn on it. The entry is fetched by
  `auth.did`, so a device can only correct the binding it authenticated as.

  A malformed extension is **ignored, not rejected**. A heartbeat's real job
  is refreshing `lastSeenAt`, and failing the call over a bad name would make
  a device with a client-side bug look offline — the more expensive error,
  because it is the one that sends an operator after a machine that is running
  fine. The 1..=128 bound the untyped `ext` slot cannot inherit from the
  register schema is enforced here instead.

  The extension key is defined once, in the SDK that produces it, and imported
  by the service that honours it — the two sides otherwise agree by string,
  and a typo on either would be a rename that silently never happens.

  `device_heartbeat_named` is a new method rather than a wider
  `device_heartbeat`: this crate is consumed across repositories, and
  widening a public signature would spend a breaking release on a diagnostic
  field. The new `ext` member on `DeviceHeartbeatBody` is still a public-field
  addition, so this is a **minor** for `vta-sdk`, not a patch — nothing in the
  workspace or in OpenVTC constructs that struct, but the semver report will
  name it and the release should follow it.

  A VTA that does not understand the extension ignores it (SPEC §4.5.1): the
  heartbeat still refreshes liveness and the name stays as it was.



### Fixed

- **sdk**: Stop rewriting the envelope a Trust Task proof covers ([#1192](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1192))

An operator running `pnm contexts create` against a production VTA got:

      Protocol error: trust task failed [proofRequired]: proof required but
      not present

  That is `SpecPolicy::enforce` on the VTA's dispatch spine refusing a document
  whose specification declares `proof` REQUIRED (SPEC §7.2 item 7a).

  The cause is the one #1184 fixed: `didcomm_transport` and `tsp_transport` built
  every client with `identity: None`, so `build_task_document` set no `issuer` or
  `recipient` and `signed_task_document` attached no proof. What is new here is
  why it reported itself as `proofRequired` rather than the `malformedRequest:
  … no in-band recipient` #1184's changelog describes. `address_trust_task`
  back-fills both members on the TSP paths, which satisfies item 5b — so a TSP
  document sails past the recipient check and lands on the proof check instead.
  Same defect, two names, depending on transport.

  It is released in vta-sdk 0.31.1; pnm-cli 0.14.0 was cut against 0.31.0 and has
  not been re-released, so an installed binary still carries it. Rebuilding, or
  `--transport rest`, is the operator's way out.

  Three things this changes.

  `address_trust_task` no longer assigns `issuer` and `recipient`
  unconditionally. A Data-Integrity proof covers every member but `proof`, so
  writing either one *after* signing turns a valid signature into `proofInvalid`
  at the far end — a failure that names the proof and says nothing about the
  rewrite that caused it. The values come from the same triple the identity was
  built from, so the assignment was a no-op; "it happens to be equal" is not
  something the next constructor has to keep true, and nothing was checking. It
  now fills only an absent member and refuses a disagreement, since neither
  answer is safe: honouring the transport breaks the proof, honouring the
  document sends it somewhere the caller did not ask for.

  A new test builds the document the SDK actually sends and runs it through
  `schema_index::spec_policy_for(uri).enforce(..)` — the same call the VTA makes.
  The existing tests checked `issuer`, `recipient` and `proof` by name and
  passed, because they were written from the same understanding as the code.
  Asserting against the registry means a new flag starts being checked without
  the test being edited. It covers a mutation and a read deliberately: the proof
  flag falls almost exactly along that line, so a client that only ever listed
  saw nothing wrong.

  The rationale on `signed_task_document` said "72 of the 109" specs require a
  proof. It is 210 of 344 in trust-tasks-rs 0.17 — and the number that actually
  justifies the hard error is `recipient`, which 343 of 344 require.

  `docs/05-design-notes/trust-task-envelope-conformance.md` records the
  diagnosis and the two instances of the same root cause still live on main: a
  `did:webvh` bundle holder cannot sign at all, because `trust_task_sign` refuses
  a non-`did:key` holder — so a provisioned integration cannot dispatch any of
  the 210 proof-requiring tasks; and `VtaClient::new` + `set_token_async` carries
  no identity, which is the documented `url + token` rung of the `AgentConnect`
  ladder. Neither is fixed here: the first needs a decision about how a
  `did:webvh` integration signs.

  Verified with `cargo fmt --all --check`, `cargo check --workspace
  --all-targets`, `cargo clippy --workspace --all-targets -- -D warnings`, and
  `cargo test -p vta-sdk` (298 passing).



## [0.31.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.31.0...vta-sdk-v0.31.1) — 2026-08-28


### Fixed

- **sdk**: Carry the client identity on DIDComm and TSP clients ([#1184](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1184))

`didcomm_transport` and `tsp_transport` built every client with
  `identity: None`, so `build_task_document` set neither `issuer` nor
  `recipient` and `signed_task_document` attached no proof. A conforming
  VTA rejects that with `malformedRequest`:

      specification declares recipient REQUIRED but the document carries
      no in-band recipient

  which is what `integration::startup` hits on its first call after
  connecting over the DIDComm tier. The failure surfaces from
  `fetch_did_secrets_bundle`, past the transport fallback, so
  `TransportPreference::Auto` never downgrades to the REST tier — whose
  `from_credential` constructor is the only one that already set an
  identity.

  Both transport constructors now take the identity as a required
  argument, fed from the `did:key` triple their public `connect_*` callers
  already hold, so the next variant cannot forget it. The bundle
  constructors pass `None` deliberately: their holder is a `did:webvh` and
  `trust_task_sign` signs for `did:key` holders only.

  The guard meant to catch exactly this was gated on `has_token()`, which
  is false by construction for DIDComm and TSP — it covered the one
  transport whose constructor was already correct. It now fires for any
  identity-less client, so the fault is reported locally, and named, in
  place of a wire-level `malformedRequest` that reads like a payload bug.



## [0.31.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.30.0...vta-sdk-v0.31.0) — 2026-08-28


### Added

- **credentials**: Move vta/credentials/issue to 0.2 ([#1159](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1159))

The last family behind its latest published spec. Checked against
  `website/registry.json` rather than the schema files on disk: every other
  implemented family is already on the newest published version.

  0.1 and 0.2 have identical payloads. The response differs only in how it is
  written — 0.2 composes it from `credentials/_shared/0.2`'s
  `IssuedCredentialBase` instead of restating the members inline, which is
  what stops the two drifting. The composition brings one new member,
  `issuedAt`.

  That member costs nothing to fill: `IssuedCredentialRecord` has carried
  `issued_at` since the family existed, and 0.1 simply had nowhere to put it,
  so the value was being computed, stored, and then dropped on the way out.
  It stays `Option` on our side because the shared definition declares it
  optional — a response without it is schema-valid and must still
  deserialize — but the VTA always sends it.

  The conformance sweep caught something on the way through, which is what it
  is for. Its drifted-witness check asserts the generated type rejects an
  unknown member, and 0.2's response type does not: closing a composed object
  requires `unevaluatedProperties` (`additionalProperties` is evaluated
  per-subschema and would reject the `allOf`-supplied members), and
  trust-tasks-codegen maps only `additionalProperties: false` onto
  `deny_unknown_fields`. So the generated struct is permissive where 0.1's
  was strict.

  The wire is unaffected — the schema itself is strict, so `validate_payload`
  still rejects the member. What is lost is the type-level guard, which makes
  the drifted-witness check pass vacuously. Recorded in
  `PERMISSIVE_GENERATED_TYPE` with its reason and skipped rather than left to
  give false assurance. The fix belongs in the codegen; deleting the entry
  re-arms the check.



## [0.29.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.28.0...vta-sdk-v0.29.0) — 2026-08-26


### Added

- **sdk**: Extract the agent-side connect ladder into vta_sdk::agent_connect ([#1081](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1081))

* feat(sdk): extract the agent-side connect ladder into vta_sdk::agent_connect

  Every tool that runs beside a user and talks to their VTA on their behalf
  needs the same four ways in — did:webvh bundle, scoped did:key, bearer
  token, existing pnm session — in the same order, with the same fail-fast
  rules. That ladder existed only inside vta-mcp's main.rs, so the next
  bridge had to copy 110 lines or invent a fifth way in.

  `AgentConnect` is that ladder as SDK surface. `mode()` resolves the rung
  with no I/O, so a bridge can log it (and refuse a rung it does not
  support) before connecting; `connect()` returns the authenticated
  VtaClient. Session mode keeps TransportChoice::Auto, so it inherits the
  workspace preference order (TSP > DIDComm > REST) from what both DID
  documents advertise.

  Two rules are enforced rather than documented, both carried over from the
  vta-mcp original: the two DIDComm identity modes are mutually exclusive,
  and a half-configured rung errors naming the missing fields instead of
  falling through to session mode — a bridge silently authenticating as the
  operator rather than as its scoped agent identity is the failure that
  matters here. ConnectMode::is_dedicated_agent() makes the same
  distinction available to callers deciding whether to enroll as a device.

  vta-mcp is refactored onto it, which is what proves the extraction: its
  build_client is now a pure args -> AgentConnect mapping plus a connect,
  and its tests assert which rung a set of flags selects.

- **vtc**: Tell a member when the community removes them ([#1060](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1060))

Removal was the most consequential thing a community does to a member and the
  one it delivered with the least information — none. There was no outbound
  message on any removal path. The only signal a removed member could observe was
  a side effect: the revocation bit on their membership credential flipping. They
  inferred their own removal from a status list and learned nothing about why.

  `vtc/members/removal-notice/0.1` (published upstream as
  trustoverip/dtgwg-trust-tasks-tf#256) now goes out from both admin paths,
  carrying the deciding administrator, the moment the decision took effect, the
  resolved disposition, and the operator's reason.

  **Signed, because the recipient is not the audience.** Authcrypt already proves
  the sender to the member. But this is the one member-facing message whose value
  lies in showing it to somebody else — an appeal, a dispute, another community
  weighing a rejected applicant. Forwarded, an unsigned notice is an assertion
  anyone could have written. So it is a Trust Task document with a Data Integrity
  proof, packed in the trust-task envelope — note `TRUST_TASK_ENVELOPE_TYPE`, not
  the task URI, which is a mistake this workspace has made before and which a
  conformant peer rejects silently.

  **Thirty days, because there is no second route.** `resolve_auth_role` refuses
  any DID without an ACL row and removal hard-deletes it, so a removed member
  cannot authenticate at all: every authenticated route, including any poll that
  might have served the notice, closes at the moment the removal lands. The act
  this reports is the act that ends their ability to ask about it. `send_to_member`
  already had a durable outbox, so this needed a deadline parameter rather than
  new machinery — `send_to_member_by`, with the six existing callers keeping the
  24h default.

  A member offline beyond the window still never learns. No window fixes that; the
  honest fix is a retrieval path not gated on an ACL row, which is a larger design
  than this. Stated in the spec and in the constant's doc comment rather than left
  for someone to discover.

  **Never for a self-leave.** `remove_inner` serves both the admin path and the
  DIDComm self-leave. A member who chose to leave already has their receipt, and
  telling them they were "removed" is a different and worse thing to be told.

  **Best-effort.** The notice never fails the removal. That has already happened
  and is durable; refusing the operator's request because the notice could not be
  *queued* would leave the member removed and the operator believing they were
  not. Failures log loudly — and log "queued", not "sent", because a DIDComm `Ok`
  means the mediator accepted the frame and nothing more (R1.1).

  Seven tests. Four unit: payload shape, a blank reason omitted rather than sent
  as an empty string, the two codes distinguishable, and the payload validated
  against the *published* schema — the check that catches the implementation
  drifting from the spec it claims to implement.

  Three end-to-end over a real mediator, because only a peer holding the document
  demonstrates the feature: an admin removal arrives signed with its reason and
  deciding admin, a purge says it was a purge, and a self-leave sends nothing. Two
  of them first failed on `no active removal policy`, which was the paths
  differing exactly as specified — a purge deliberately skips the removal policy,
  which is why that one passed before the fixture seeded any.

- **app-state**: A third store for versioned, namespaced application state ([#1051](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1051))

Applications built on a VTA have had nowhere to keep versioned metadata.
  Adds `vta/app-state/{get,put,list,delete,get-many,put-many}/1.0` — a store
  beside the secrets vault and the credential vault, for JSON an application
  owns and the VTA does not interpret.

  Records are addressed `(contextId, namespace, key)`. The namespace scopes one
  application so several tools can share a context without colliding, and is the
  seam a per-namespace grant would later use — which is why it is part of the
  address rather than a prefix convention on the key. In 1.0 a namespace is
  collision avoidance and NOT a trust boundary: an application with write access
  to a context reaches every namespace in it, and the `put` and `delete` specs
  say so normatively. Isolation means separate contexts.

  Deliberately not built on `vta/memory/*`. `MemoryItem` is `{key, value}` with
  nothing to hang a precondition on, and its `list` returns the whole context —
  but the argument that settles it is that "forget everything" has to stay a safe
  thing to ask an agent, which it cannot be if account state lives there.

  Three properties are why this is a store rather than a field on an existing one.

  **One counter per `(contextId, namespace)`, not per record.** A record's
  `version` is the counter value its most recent write took, so one number is
  simultaneously the optimistic-concurrency token `expectedVersion` compares
  against and the watermark `sinceVersion` compares against. A per-record counter
  serves the first but cannot serve the second — two records' counters are not
  comparable, so no single number means "everything after this point" — and would
  have forced a second sequence kept consistent by hand. The cost is that a
  record's version jumps by whatever its neighbours consumed, which the wire
  contract states: versions are opaque and monotonic, never an edit count.

  **A failed precondition returns the current version AND value.** A bare
  rejection obliges a re-read, and the re-read races the next write; the pattern
  has no fixed point under contention. Returning the winner's view removes the
  race rather than narrowing it, and the spec makes it normative.

  **Delete leaves a versioned tombstone, and the tombstones are reaped.** Without
  one, a consumer pulling from a watermark learns of every create and update and
  never of a deletion, so deleted records resurrect on its next rebuild.
  Retention is `app_state.tombstone_retention_days` (default 30, matching the
  vault's `grace_days`) — a destructive window is an operator's choice, not a
  constant — and `list` advertises the configured value, since a consumer
  schedules against that number. The sweeper runs from the storage thread beside
  the ACL/consent/vault sweepers.

  The sweeper reaps a *prefix*, not a set: each namespace walks its tombstones in
  version order and stops at the first still inside the window. Reaping a later
  tombstone while leaving an earlier one would make the reap watermark
  unstateable — no single number would describe what survives, which is precisely
  what `watermarkTooOld` has to be able to say. `0` days disables reaping, and
  that is enforced at the call site rather than as a zero cutoff, which would mean
  the opposite.

  Version reservation is fsynced and re-seals the TEE integrity manifest, for the
  reason `vti_common::store::counter` gives for BIP-32 counters: a counter
  surviving only in the journal buffer can be re-derived after a crash and reissue
  a used value. Here a reused version means two records collide on one `appv:`
  index key, so one disappears from the change feed and every incremental consumer
  misses that change permanently, silently. A batch reserves a block and pays one
  fsync rather than N; writes that then fail leave gaps, which are safe and
  tested.

  Retry safety: reads are `ReadOnly`, `delete` is `RetrySafe` (a second delete
  finds a tombstone and deliberately takes no new version, so a watcher sees
  nothing), and `put`/`put-many` are `Keyed` — a `put` without `expectedVersion`
  does not converge, and the class is per URI, not per payload.

  Blobs are deliberately out of scope in 1.0; adding a `blobRef` is additive.

  Concurrency is a process-local lock per namespace, not a store-layer
  compare-and-swap. fjall takes an exclusive database lock so two processes cannot
  share a store, and the vsock protocol has no atomic opcode — its
  `insert_if_absent`/`swap` are already non-atomic fallbacks. A CAS today would be
  atomic exactly where the lock suffices and a warn-and-fallback exactly where it
  would need to be real. Recorded in the design note with what would change that.

  Schemas published upstream as trustoverip/dtgwg-trust-tasks-tf#252 and #253;
  this depends on the released trust-tasks-rs 0.11.2, pinned to a minimum patch so
  an older resolve fails as a stale dependency rather than as unspecced URIs.
  Conformance witnesses cover all six URIs, so nothing enters
  `UNSPECCED_DISPATCHED_URIS`.



### Changed

- Delete the Verifiable-prefixed credential tags that were never DTG types ([#1071](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1071))

`VerifiableMembershipCredential` and `VerifiableEndorsementCredential` are not
  DTG credential types and never were. The specification defines seven concrete
  subtypes; neither is among them, and nothing in this stack has ever issued
  either. They survived as a name, a pair of literals and a compatibility shim,
  and between them they broke cross-community recognition for every real
  presentation ([#1062](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1062)).

  Four places, one cause.

  **The SDK constant.** `VERIFIABLE_MEMBERSHIP_CREDENTIAL_TYPE` held the value
  `"MembershipCredential"`, with a doc comment explaining that the prefix in the
  name was historical and the tag did not have it. A constant whose name
  disagrees with its value is an invitation, and it was taken: someone reading
  the name hand-rolled `"VerifiableEndorsementCredential"` into the recognition
  path, where it matched nothing. Renamed to `MEMBERSHIP_CREDENTIAL_TYPE`, and
  `ENDORSEMENT_CREDENTIAL_TYPE` added beside it so the VEC tag has a home rather
  than being a literal at the point of use.

  **The compatibility shim.** #1063 added `LEGACY_TYPE_TAGS`, accepting both
  prefixed tags from peers predating the catalog adoption. Nothing is published,
  so no such peer exists — and a reference implementation that accepts a type the
  specification does not define reintroduces exactly the drift the function it
  sits in was written to prevent. Removed; the test that pinned the behaviour now
  pins its refusal.

  **The audit trail.** Emitted envelopes recorded `credential_type:
  "VerifiableMembershipCredential"` / `"VerifiableEndorsementCredential"` — tags
  no credential ever carried, in the one record meant to be authoritative after
  the fact. They now record what was issued.

  **The policy input.** `issuer_member` / `subject_member` were carried alongside
  `issuer` / `subject` for operator policies written against the pre-#1061 shape.
  There are no deployed operator policies to preserve, and two spellings of one
  concept is how the concept drifts. The duplicates are gone and the surviving
  fields carry `is_current`.



### Fixed

- **vta**: Three of the four responses the conformance layer found ([#1114](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1114))

Closes three of the four violations #1113 reported. The fourth is the vault
  pair, blocked on trust-tasks-rs 0.11.16 (dtgwg-trust-tasks-tf#268).

  `vta/webvh/dids/get/1.0` carried its record under `#[serde(flatten)]` since
  #849, to make the folded task a strict superset of the two shapes it replaced.
  That superset was readable by no conforming client: the response is
  `additionalProperties: false`, so a flattened record fails on all eleven
  members and the `ext` slot is unreachable. Its sibling settles which side
  moves — `dids/list` carries the same component nested under `dids` and has
  always conformed, so flattening made `get` the outlier in its own family.

  Both SDK client methods decoded the flat shape straight into
  `WebvhDidRecord`, so the workspace compiled clean while the wire broke. They
  now project the envelope. `webvh_get_did_round_trips_after_the_get_log_fold`
  predicted exactly this in its doc comment and caught it.

  `provision/integration/0.2` sent `null` for `adminTemplateName` and
  `webvhServerId`, the only two of five `Option<String>` members without
  `skip_serializing_if`.

- **vtc**: A null the schema forbids, and three fixtures that lied ([#1099](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1099))

Four entries close, and three of the four closed because the **ledger was
  wrong**, not because anything about the service changed. Drift **15 → 12**,
  with `join-requests/submit` narrowed from both sides to response-only.

  Found by making the conformance probe print the *actual* parse error for
  every drift entry rather than re-reading the notes — the same technique that
  surfaced the #1098 defect. The notes are prose and can be wrong in either
  direction; the schemas cannot.

  ## One real bug: a `null` where the schema says `object`

  `JoinRequest.policyDecision` is `Option<JsonValue>` with `#[serde(default)]`
  and no `skip_serializing_if`, so it went out as `"policyDecision": null` on
  every row that had no policy decision — which is every row in Phase 1.

  The component types it **`object`**, not `["object", "null"]` as it types the
  neighbouring `vpClaims` and `decision`. It is not required, so *absent* is
  how you say "no policy decision"; `null` is a type error. Now omitted.

  `JoinRequestSubmitBody.extensions` in `vta-sdk` had the identical shape — a
  bare `#[serde(default)]` `JsonValue` serialising `Value::Null` against a
  schema that types it `object`, so a minimal client's submit was
  non-conformant. The existing note had diagnosed this exactly and called it "a
  one-line fix in vta-sdk"; this is that line.

  Both are the null-into-`Option` class that shipped `keys/create/0.1` broken.

  ## Three fixtures that lied

  **`totalEstimate` was invented.** The `paginated()` helper hand-wrote
  `"totalEstimate": 12`. Nothing in the workspace ever sets `total_estimate` to
  `Some` — it is `skip_serializing_if = "Option::is_none"` and every producer
  passes `None`, so it has never reached the wire. The fixture made
  `endorsement-types/list` look non-conformant against a schema that simply
  does not define the member.

  **`endorsement-types/list`'s note blamed `createdByDid`**, which has been
  defined upstream since 0.11.8. The real error was the invented
  `totalEstimate`. Entry now `checked!`.

  **`community/profile/*`'s notes over-claimed.** `show` listed
  `relationshipIdentifierDefault` among its unspecced members — defined as of
  0.11.8. `update` claimed `fieldsChanged` was a divergence; the response
  schema defines it. That one is worth naming precisely, because it is a trap
  in how the probe reads: **a serde parse stops at the first unknown member and
  never reaches the rest**, so everything a note lists after the first is
  inference, not evidence. Both notes now say only what the schema actually
  refuses.

  ## What the remaining twelve are

  With the notes corrected, the residue is short and honest:

  - `communityDid` / `createdAt` on `CommunityProfile` — 2 entries, one change
  - `credential` / `expiresAt` not on the stored endorsement row — 2 entries,
    a storage decision (see #1098)
  - `factsTemplate`, `etag`, `deployedAt`/`sizeBytes`, the diagnostics
    transport half — 4 entries, service ahead of spec
  - `auth/recognise`, `install/claim/start`, `install/claim/finish`,
    `join-requests/submit` — 4 entries, genuine design questions

  ## Gates

  - `cargo clippy --workspace --all-targets -- -D warnings`
  - `cargo test --workspace --no-fail-fast` — the whole workspace, since this
    touches `vta-sdk`
  - `cargo fmt --all --check`

- **sdk**: Look for pnm sessions where pnm actually writes them ([#1087](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1087))
- **mcp**: Look the pnm session up under the key pnm actually writes ([#1083](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1083))

`vta-mcp --vta <slug>` — the invocation its own README documents — could
  never find a session. `pnm` stores every login under the keyring key
  `vta:<slug>` (`vta_keyring_key`, pnm-cli/src/config.rs), `cnm` uses
  `community:<slug>` for the same reason, and neither session backend adds
  a prefix on the way in or out. vta-mcp passed the bare slug, so the
  lookup missed and the operator was told they were not authenticated.

  That failure mode is worth naming: from the operator's side it is
  indistinguishable from an expired login. They run `pnm auth status`, are
  told they are fine, and are none the wiser.

  The rule now has one definition, `agent_connect::pnm_session_key`, next
  to the connect ladder both agent-side bridges share — a second consumer
  (the agent-memory service) hit exactly this. It is idempotent, so an
  operator who worked the bug out and passes `vta:mine` keeps working.

- **vtc**: Tell a rejected applicant why, on the one path built to recover it ([#1058](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1058))

`project_status` projected `needs` / `presentationDefinition` for a
  `Deferred` request and bare `{requestId, status}` for a `Rejected` one.
  The evidence existed on both rejection paths and neither reached the
  applicant through the poll.

  The correlated `VerdictResponse` was the only place a `{code, reason}`
  ever reached an applicant, which makes it a one-shot delivery: a socket
  that was down, a reply that was lost, or a rejection an admin took hours
  later, and the reason was unrecoverable. The poll is the natural recovery
  path and it was the one path that deliberately stripped it. An
  admin-rejected applicant could never learn why at all — `reject_pending`
  emits no message to them, and the operator's reason reached only the
  audit log, which no applicant can read.

  Both paths now write one `JoinRequest::decision` field — code, optional
  reason, and the decision's own timestamp — and the poll projects it. One
  field rather than two, because the whole failure was two producers of the
  same fact drifting apart. It is deliberately *not* `policy_decision`: an
  operator's decision is not a policy verdict, and recording it as one
  would make the audit trail lie about where the refusal came from. The
  admin path carries `ADMIN_REJECT_CODE` ("admin-reject"), which is what
  lets a client tell "the rules refused you, satisfy them and re-apply"
  from "a human refused you, re-applying changes nothing".

  `decidedAt` is separate from the response document's `issuedAt` because
  `issuedAt` is when *this document* was produced. For an admin reject the
  two diverge by however long the applicant takes to poll. The test proves
  the distinction the only way it can be proved: poll twice, and `issuedAt`
  moves while `decidedAt` names the same moment.

  Rows rejected before this existed are not abandoned. An auto-deny always
  wrote the serialized `Deny` verdict, so `decision_for_applicant` falls
  back to it — recovering the code and reason, and reporting `decided_at:
  None` rather than back-filling a timestamp that would tell the applicant
  they were rejected the instant they polled. A legacy *admin* reject has
  nothing to recover and answers exactly as it did before.

  Also adds `VerdictResponse::deny`, which the issue asked for alongside:
  the deny shape had `allow` and `refer` constructors but was hand-assembled
  at its one call site, and this change gave it a second producer.



### Chore

- **vtc**: Recognise and submit 0.2 — drift reaches zero ([#1105](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1105))

Retargets `auth/recognise` and `join-requests/submit` to the `0.2` versions
  published by trustoverip/dtgwg-trust-tasks-tf#264.

  **Drift 2 → 0.** Every Trust Task this service binds now speaks the schema it
  publishes, on both sides. It was 33 when the sweep landed yesterday.

  ## Why these two moved the spec rather than the service

  Both were recorded as "the service's shape is arguably stronger". Reading them
  properly, one was not arguable at all.

  **`auth/recognise/0.1` took `{vec, vmc}` — a replayable impersonation token.**
  Both credentials are bearer artifacts, so anyone who obtained the pair from a
  relayed join, an audit log, a backup or a compromised device held everything
  the payload required, and the recognising community could not distinguish the
  subject from someone holding a copy. No proof of key possession, no freshness,
  no audience binding: one captured pair worked at every community that
  recognised the issuer, indefinitely. This service has required a holder-signed
  presentation — nonce, `domain`, holder-is-subject — since P0.2. `0.2` publishes
  that.

  **`join-requests/submit/0.1` returned `status: const "pending"`** where a
  submission has four outcomes. `0.2` returns a verdict.

  ## One real find in the retarget

  `VerdictEffect` serialised **`request_more`**, but I had specced `requestMore`
  in #264, and SPEC §4.10 rule 4 is explicit that specification-defined decision
  values are lowerCamelCase. So the wire was wrong.

  The fix is not to change either vocabulary wholesale, because there are two of
  them and both are correct in their own language:

  - **Rego authors verdicts.** Operator-written policy returns
    `{"effect": "request_more", …}`, and snake_case is that language's idiom —
    `vtc-service/policies/default/join.rego` and every deployed policy alongside
    it. Re-casing there would break operator policies to satisfy a wire rule
    that does not govern them.
  - **The wire publishes `requestMore`**, per §4.10 and the new
    `vtc/_shared/0.1/ceremony#VerdictEffect`.

  `VerdictEffect` is the boundary: it now serialises camelCase and keeps
  `#[serde(alias = "request_more")]` so anything producing the policy spelling
  still deserialises. That is the same storage-versus-wire split `EndorsementRow`
  ([#1096](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1096)) and `GenerationRow` ([#1095](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1095)) draw, applied to a policy vocabulary
  instead of a keyspace.

  The test that caught it now demonstrates the boundary instead of hiding it —
  its inline Rego authors `request_more`, and it asserts the wire says
  `requestMore`, with a comment saying why both are right.

  ## The table at zero

  `KNOWN_DRIFT_COUNT` stays asserted at `0`. It can no longer shrink, so the only
  thing it can do is catch a regression — which is what an asserted count is for.
  A new task that diverges must add a `drift!` entry and raise it deliberately.

  The `drift!` macro, `Side`, and `Conformance::KnownDrift` are now unconstructed
  and kept with `#[allow(dead_code)]` rather than deleted. They are the
  vocabulary for *recording* a divergence, and a table with no way to say "this
  diverges, on this side, for this reason" invites the next author to leave a
  real divergence unrecorded rather than write the machinery back. Deleting them
  would make the zero look permanent instead of current.

  ## The header, rewritten

  It described a 33-entry backlog. It now records how the 33 actually closed,
  because the distribution is not what the sweep predicted:

  | | |
  |---|---|
  | **10** | by correcting this service's wire shapes |
  | **19** | on dependency bumps alone — the specs had moved and the notes had not |
  | **4** | by correcting the **specification**, once the published shape turned out to be the weaker one |

  That last group is the one worth remembering. A conformance table makes
  divergence visible and says nothing about which side is wrong, and *"the schema
  requires X and the service omits X"* reads as an accusation against the
  implementation. Twice it was the schema. Once — `install/claim` — the
  requirement had been built, found impossible in a browser, and removed two
  months **before** the specification demanding it was written, and this table
  recorded that as the service being behind on a security control.

  ## Gates

  - `cargo clippy --workspace --all-targets -- -D warnings`
  - `cargo test --workspace --no-fail-fast`
  - `cargo fmt --all --check`

- **deps**: Bring every dependency to latest, collapsing two duplicates ([#1055](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1055))

`cargo outdated` reported 13 direct dependencies behind and `cargo update`
  had 36 compatible updates waiting. Both are now clear: `cargo outdated`
  reports "All dependencies are up to date".

  Two of these were not cosmetic.

  **p256 was duplicated in the build.** Our crates declared `0.13` while
  `affinidi-crypto` — reached through `affinidi-data-integrity` and the TDK —
  already pulled `0.14`, so the graph carried two copies of a curve
  implementation. The lock now holds a single `p256 0.14.0`. The bump brings
  `elliptic-curve` 0.14 and `ecdsa` 0.17, which rename the SEC1 family:
  `EncodedPoint` -> `Sec1Point`, `From/ToEncodedPoint` -> `From/ToSec1Point`.
  Renamed across `vta-keys`, `vta-service` and `vti-webauthn`.

  **tokio-tungstenite was load-bearing, not incidental.** `vta-mobile-core`
  depends on it solely as a feature enabler: iOS has no native trust store, so
  `rustls-tls-webpki-roots` has to be on graph-wide or the mediator WebSocket
  fails with "no native root CA certificates found". Features unify per major
  version, so the declaration only works while it matches the version
  `affinidi-messaging-sdk` pulls — and the SDK moved to 0.30 in this refresh.
  Updating everything *except* this one would have stranded the enabler and
  broken iOS `wss://` silently.

  The rest:

  - `rcgen` 0.13 -> 0.14 (dev). `signed_by` takes an `Issuer` rather than a
    `(certificate, key)` pair, and `self_signed` borrows instead of consuming.
    The mdoc IACA test helper builds its issuer with `Issuer::from_params`,
    which is also a more direct statement of what it wanted.
  - `syn` 2 -> 3 (dev). No source change; syn 3 was already in the graph via
    `trust-tasks-rs`.
  - `rmcp` 1.7 -> 3.1.4. Two majors, one rename: `Content` -> `ContentBlock`.
    The `#[tool_router]` / `#[tool_handler]` macro surface the crate is built
    on is unchanged.
  - 36 lockfile updates, including `trust-tasks-rs` 0.11.3 (the corrected
    `vta/app-state` error taxonomy from dtgwg-trust-tasks-tf#253) and the AWS
    SDK set. `rustls-pemfile`, one of the unmaintained crates `cargo audit`
    flags, drops out of the graph entirely.

  Two deliberate choices where the shortest path was worse:

  `vti-webauthn` keeps parse-then-validate rather than collapsing to the
  one-shot `PublicKey::from_sec1_bytes`. That call merges "malformed SEC1
  encoding" and "valid encoding, point not on the curve" into one error, and
  those say different things to whoever reads the log — a broken client versus
  a point somebody chose.

  BIP-32 P-256 derivation replaces the now-deprecated `FieldBytes::from_slice`
  with `TryFrom` and a real error arm. The input is a fixed 32-byte window of a
  SHA-512 HMAC so it cannot fail, but the length check is now explicit rather
  than resting on a panic inside a deprecated helper.

  Unchanged and still suppressed: the four `cargo audit` advisories ignored in
  `deny.toml`, all transitive through the AWS SDK's hyper 0.14 / rustls 0.21
  path. `cargo deny check advisories` passes.



## [0.28.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.27.0...vta-sdk-v0.28.0) — 2026-08-22


### Added

- **discovery**: Serve canonical capability negotiation, drop the parallel REST route ([#1042](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1042))

* feat(discovery)!: serve canonical capability negotiation, drop the parallel REST route

  Clients had no way to ask a VTA which Trust Tasks it serves. Calling one it does
  not is a 30-second DIDComm timeout with no explanation — the failure mode
  `didhosting-083-retired-task-uris` describes.

  The answer already existed and we were not serving it. `trust-task-discovery/0.1`
  is a published family in the dtgwg-trust-tasks-tf registry, carried by the
  `trust-tasks-rs` we already depend on: a client sends slug-glob patterns (`*`,
  `acl/*`, or an exact slug) and gets back the Type URIs the responder serves plus
  the framework version it targets. Nothing needed inventing, and — unusually for a
  new family — nothing needed specifying upstream first.

  The VTA answers **from its own dispatch table**. `dispatched_uris()` was already
  generated by `dispatch_table!` from the same declarations that build the match
  arms; it is now available at runtime rather than only under `cfg(test)`. A
  hand-maintained list would be a second source of truth, and an overstated
  discovery response is worse than none: a client believes a task is available and
  finds out on a live call.

  **What this does not do.** It answers "do we both know this task, at this
  version". It does not answer "do we agree how its payload is spelled" — two peers
  can both serve `contexts/create/1.0` and still disagree about `basePath` vs
  `base_path`, which is what #1033 was. Said plainly on the SDK method, because the
  obvious misreading is that discovery makes wire skew detectable.

  ## GET /capabilities is gone

  Nothing consumed it: `VtaClient::capabilities` goes over `rpc_tt` like every
  other task, and no doc or downstream reads the route. A REST route running
  parallel to a Trust Task is precisely the shape #1020 removed everywhere else —
  the Trust-Task surface is already reachable over REST at
  `POST <base>/trust-tasks`.

  Removing it also dissolved the reason #1034 deferred folding
  `CapabilitiesResponse`: the hesitation was re-casing a public discovery endpoint
  whose readers nobody can enumerate. With the endpoint gone the only consumers
  left decode this very struct, so the fold is free and taken here.

  ## Both remaining inert aliases folded

  `UpdateRetentionBody` too, so `audit/update-retention` stops taking a snake_case
  request and returning a camelCase response — an asymmetry nobody chose, in one
  file, one screen apart. This is a request body, so the risk runs the other way: a
  client on this version sends `retentionDays` and an agent predating the change
  rejects it. That is the same trade #1000 made for every request body it folded;
  it is taken deliberately rather than inherited.

  `INERT_BY_DECISION` in the census is now **empty**, which is the intended end
  state rather than a coincidence.

  ## Notes for review

  - The `openapi_spec_describes_registered_routes` assertion was pinned on
    `/capabilities` as "the first route migrated to OpenAPI-aware registration".
    Re-pinned on `/auth/challenge` rather than deleted: what it actually asserts is
    that `routes!()` registration still lands operations in the served document,
    and that property did not leave with the route.
  - The two `capabilities_*` integration tests now drive the Trust-Task surface.
    The properties they assert — authenticated, reports features — are unchanged;
    only the door is.
  - A wrong assumption caught by its own test: ACL folded to the **top-level**
    canonical family, so the slug is `acl/grant/0.1`, not `vta/acl/grant/0.1`. The
    first draft of both the handler test and the conformance witness used the
    VTA-namespaced form. It fails silently — a wrong pattern returns an empty list,
    not an error — so the corrected test asserts the negative case too.



### Changed

- **discovery**: Retire vta/discovery/capabilities — every member had a better home ([#1044](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1044))

* refactor(discovery)!: retire vta/discovery/capabilities — every member had a better home

  #1042 reduced this task to `version` + `webvhServers` + `didCreationModes` and
  left a question: does what remains still earn a task? Audited each member. No.

  - **`version`** — `GET /health/details` already reports it, at the same auth
    level and from the same `env!("CARGO_PKG_VERSION")`. A duplicate, though a
    benign one: both read the same constant, so they cannot disagree.

  - **`webvhServers`** — a *lossy* duplicate of `webvh/servers/list/1.0`.
    `WebvhServerInfo {id, label}` against `WebvhServerRecord {id, did, label,
    createdAt, updatedAt}`, from the same `webvh_store::list_servers` call. The
    obvious objection is auth — a cheap summary for callers who cannot see the
    full list — and it does not hold: `list_webvh_servers` is commented "Any
    authenticated user can list servers", the same gate. No production code read
    it from here; `vtc-service`'s setup wizard already called the dedicated task.

  - **`didCreationModes`** — dead, and misleading. No consumer in this repo or
    OpenVTC. Derived entirely from `cfg!(feature = "webvh")`, which is the same
    species as the `features` booleans #1042 removed. Its vocabulary —
    `vta-built` / `template` / `final` / `user-specified-keys` — appears nowhere
    else in the codebase; it dates to #22 in April and predates `WebvhPathMode`,
    which is the axis DID creation actually turns on. The fixtures "covering" it
    asserted `["webvh"]`, a fourth vocabulary again, so its test coverage was
    fiction of the same kind #1033 was about.

  So the task is gone, along with the `discovery/1.0/*` DIDComm protocol beside
  it — which was routed unauthenticated, worth noting on the way out.
  `trust-task-discovery/0.1` ([#1042](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1042)) answers the one question this surface should
  have been answering.

  This also discharges the `UNSPECCED_DISPATCHED_URIS` entry by deletion rather
  than by a spec, which is the cheaper way to shrink that list when the answer is
  "this should not exist".

  ## Consumers

  `vta-mcp`'s `vta_capabilities` was the only one, and it becomes
  `vta_supported_tasks`. Not a rename: the old tool promised four answers, three
  better held elsewhere and one describing nothing. What an agent needs before
  calling an operation is whether the VTA serves it, and the tool description now
  says so — including that calling an unserved task fails as a transport timeout
  rather than a clear error, which is the reason to ask first.

  ## On retiring rather than deprecating

  `deprecation.rs` sets this repo's practice for removing a REST route: mark it,
  count usage, delete on an observed zero rather than a guessed date. There is no
  equivalent for Trust Task URIs, so that path was not available. The
  justification here is the audit — zero consumers across both repos, plus a
  vocabulary that corresponds to nothing — rather than a metric. Worth saying
  plainly, because it is a weaker instrument than the one the REST routes get.

  While there: the `GET /capabilities` row in that same table was left dangling by
  #1042, matching a route that no longer exists. Nothing catches that — no test
  ties the table to the live router — so it is removed by hand.

- **sdk**: One wire, one type — decode the agent's own bodies ([#1037](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1037))

#1033 fixed eleven Trust-Task call sites where the client's decode type had
  drifted from the agent's body, breaking every `pnm contexts` command, four `pnm
  keys` commands, seed rotate/list and the MCP surface. It fixed them with `serde`
  aliases, which restores compatibility without removing the hazard: the wire still
  had two structs, and either could move alone again.

  The audit behind it found the correlation was total. Of 61 call sites, the 50
  decoding a shared `protocols::**` type were all fine and all 11 with a private
  type in `client/types.rs` were broken. Not a coincidence to test around — the
  defect itself.

  Each of the eight duplicates is now a `pub use` of the body the agent
  serializes. The client-facing names are kept, so `get_context` still returns
  something called `ContextResponse`; what changed is that the name now refers to
  `CreateContextResultBody` rather than a copy of it. Two ends cannot disagree when
  there is one end.

  Two things fell out that a field-by-field mirror had been hiding:

  - **`vta contexts create --parent x` rendered no parent.** `bootstrap_cli.rs`
    carried an adapter whose comment said the two types were "identical on the
    wire". They were not: the client struct had no `parent`, so the adapter dropped
    it silently on every offline context render. Deleting the adapter fixes it, and
    the compiler found it — `missing field `parent`` was the first error after the
    re-export landed.

  - **`{:?}` on a key-secret response printed the raw private key.** The client's
    `GetKeySecretResponse` derived `Debug`; the agent's `GetKeySecretResultBody`
    hand-writes it to redact `private_key_multibase`, precisely so a caller cannot
    tracing-log it by accident. Sharing the type inherits the redaction.

  The ACL pair deliberately stays two types. `AclEntryResponse` renames `subject`
  to `did` and `scopes` to `allowed_contexts` and converts RFC 3339 to the epoch
  seconds the CLI speaks — it is an adapter with real logic, not a mirror, and it
  cannot be re-exported. It keeps its seam cases, which matters more now: an
  adapter that computes can be wrong in ways a copy cannot.

  Request builders also stay local. `CreateKeyRequest` and friends exist for
  ergonomics and *produce* the wire shape rather than describing it, so they cannot
  drift the same way.

  ## The tests shrink, on purpose

  Nine cases in `trust_task_decode.rs` are deleted. They serialized the agent's
  body and decoded it into the client's type; with one type on both sides that now
  asserts `serde` round-trips a type through itself — true of every type
  everywhere, and no longer a fact about this codebase. Keeping them as
  reassurance would be keeping exactly the kind of vacuous assertion that let
  `acl/update` ship broken through three PRs.

  What remains is the part that is still real: the ACL adapter, and the legacy
  snake_case direction. That second one is arguably stronger than before — it now
  exercises the intake aliases on the **agent's** types, which is where every
  consumer's backward compatibility comes from, not just this client's.

  `COVERED_BY_SEAM_TEST` in the census drops from nine names to one. That is the
  shape the census was built for: the list shrinks as duplicates are removed rather
  than growing as they are papered over. The census itself is unchanged and was
  re-verified against an injected duplicate after the collapse — it still refuses a
  new client-private decode type.



### Fixed

- **sdk**: Finish the seeds/list fold, and make an inert alias fail the build ([#1040](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1040))

* fix(sdk): finish the seeds/list fold, and make an inert alias fail the build

  `seeds/list` emitted a body that disagreed with itself:

      {"seeds":[{"id":1,"status":"active","created_at":"…"}],"activeSeedId":1}

  #1000 folded Trust Task payloads to lowerCamelCase and gave 126 members an
  alias for the retired spelling. `SeedInfo` got the aliases and not the
  `rename_all` that gives them meaning, so it kept emitting snake_case with
  `alias = "created_at"` sitting on a member already called `created_at` — while
  `ListSeedsResultBody` around it moved. Adding the `rename_all` finishes that and
  activates the aliases, so a producer still sending snake_case keeps decoding.

  Safe to finish precisely because the containing body already moved: the same
  REST route (`GET /keys/seeds`) has emitted `activeSeedId` since #1000, and the
  client type is the agent's own since #1035, so both ends move together.

  ## The class, not the instances

  An alias equal to its member's serialized name accepts what would be accepted
  anyway. That is not untidiness — it is how this shipped. The code compiled,
  every test passed, and the attribute reads as though the fold happened; a
  reviewer seeing `alias = "created_at"` reasonably assumes the member is now
  `createdAt`. Both known instances were found by hand, months later, while
  auditing something else.

  `tests/inert_alias_census.rs` decides it from the source instead, for every wire
  type under `protocols/` at once. Verified non-vacuous in all three directions
  rather than assumed:

  - reverting this fix reports `SeedInfo.created_at` and `.retired_at` — it would
    have caught #1000's miss;
  - an alias injected into an already-folded struct is reported;
  - an exception entry for a type that no longer needs one is reported, so the
    allow-list cannot rot into a blanket excuse;
  - and floors on files scanned and aliases parsed, so a `syn` upgrade or a moved
    directory leaves it red rather than green over nothing.

  ## It immediately found a third instance

  `UpdateRetentionBody.retention_days`, which nobody knew about. One screen down in
  the same file its sibling `RetentionResultBody` IS folded, and even the empty
  `GetRetentionBody` carries `rename_all` — so `audit/update-retention` takes a
  snake_case request and returns a camelCase response. Plainly a miss.

  Deferred anyway, with `CapabilitiesResponse`, both recorded in
  `INERT_BY_DECISION` with their reasons and tracked in #1039. The line is whether
  the fold *completes* a change already made or *starts* a new one:

  - `SeedInfo`'s containing body already moved — finishing it removes an
    inconsistency.
  - `CapabilitiesResponse` has not moved at all, and is served on `GET
    /capabilities` as well as the task surfaces, so folding it is a fresh REST wire
    change of exactly the kind #1000 deferred.
  - `UpdateRetentionBody` is a *request* body. Folding changes what clients SEND,
    and an agent predating the change rejects the new spelling — the opposite
    direction from `SeedInfo`, where a new agent's output is absorbed by aliases
    the client already holds.

  Deleting an inert alias is the wrong repair in every case, and the census says
  so where someone would try it: the alias is the only thing that lets an older
  producer keep working once the fold lands.

  The `client_rest.rs` seeds fixture is re-cut. It carried a comment explaining
  that `seeds[]` was snake_case inside a camelCase `activeSeedId` because that was
  what the agent really emitted; that asymmetry is gone, so describing it would now
  be the fiction.



## [0.27.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.26.0...vta-sdk-v0.27.0) — 2026-08-21


### Fixed

- **sdk**: Decode the Trust-Task responses the agent actually sends ([#1033](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1033))

`pnm contexts create` fails against any agent built since #1000:

      Protocol error: trust-task response decode: missing field `base_path`

  #1000 folded Trust Task payloads to lowerCamelCase per SPEC §4.10 and excluded
  `client/types.rs` as REST bodies whose casing "no published schema pins". The
  exclusion was drawn by file path, and the path was stale: `rpc_tt` carries the
  same Trust-Task document over REST, DIDComm and TSP alike, so `ContextResponse`
  is a Trust-Task decode target and a published schema does pin it. The agent moved
  to `basePath`; the client went on demanding `base_path`.

  Eleven call sites across eight types, every one a required field with no
  `default`, so they fail hard on every transport rather than degrading:

  - contexts create / get / update / update-did / list — all of `pnm contexts`
  - keys sign / rename / revoke / export-secret
  - seeds rotate / list (`activeSeedId` only)

  `vta-cli-common` and `vta-mcp` consume these, so `pnm`/`cnm` key management and
  the MCP tool surface are equally affected. The user who reported it hit contexts
  first and would have hit `keys sign` next.

  Aliases rather than `rename_all`: this is the same Postel fold #1000 used, it
  changes nothing about what the SDK emits, and it keeps working against an agent
  that has not taken the change. `SeedInfoResponse` gets aliases it does not yet
  need, because its counterpart `SeedInfo` is the one payload struct #1000 left
  unfolded — when that lands, this type should not be what breaks.

  The casing is the symptom. The defect is that one wire has two structs, so
  either end can move alone; the 50 Trust-Task call sites that did NOT break are
  exactly those where client and agent decode the same type. Collapsing each pair
  onto one type is the real repair and is not attempted here — it changes public
  type identity for two downstream crates. The module note records that.

  ## Why no test caught a total outage

  Three layers each stopped one step short of the join. The conformance harness
  checks the agent against the published schema — green, its witness correctly
  said `basePath`. The SDK's client tests check the client against a hand-written
  mock — also green, because the mock still said `base_path`. Nothing compared the
  two fixtures, so they disagreed for two days while both suites passed.

  `vta-sdk/tests/trust_task_decode.rs` is that missing seam: it constructs the
  agent's own body type, serializes it as the agent would, and requires the
  client's own decode type to accept the bytes. No JSON literal appears in the
  derived cases, so there is no third spelling to drift. Verified non-vacuous —
  with the aliases reverted, 9 of 9 derived cases fail, each naming the CLI surface
  that is broken and printing the exact wire.

  The stale fixtures are re-cut to what an agent really sends, including the
  asymmetry a uniform pass would have got wrong: `seeds[]` stays snake_case inside
  a camelCase `activeSeedId`, because that is what the half-folded type emits.
  Re-cutting them would have silently retired the only coverage of the snake_case
  intake aliases, so that direction is now asserted explicitly by name —
  `a_legacy_agent_snake_case_response_still_decodes` — rather than left implicit in
  a fixture someone would later tidy.

  Conformance witnesses stay hand-written: they anchor the types to the spec, and
  deriving them from the types they check would make them vacuous.

  Two adjacent findings, left alone as neither is a break: `CapabilitiesResponse`
  and `SeedInfo` both received `alias` attributes in #1000 without the
  `rename_all` that would give them meaning, so both still emit snake_case and
  their aliases are inert. Filed rather than folded in, since fixing them changes
  the wire.

- **sdk/cli**: A credential store that cannot be opened must not read as "never logged in" ([#1032](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1032))

All four binaries treated an unavailable OS credential store as a warning
  and carried on. What happened next was worse than a silent fallback:
  `KeyringBackend` stayed registered, every `Entry::new` returned
  `NoDefaultStore`, and `SessionBackend::load` swallowed it and returned
  `None` — so the tool behaved exactly as though the user had never logged
  in. A silent fallback at least stores something; this silently forgets.
  OpenVTC hit the user-facing end of it: a profile kept in the Linux kernel
  keyring did not survive a reboot, and the error told the user to check
  their network.

  The four call sites are byte-identical, but their consequences are not,
  so the fix is not:

  - `pnm` and `cnm` keep their session — the admin DID and its private key
    — in the credential store and nowhere else. They now exit at startup
    via `keyring_init::install_default_store_or_exit`, which is the whole
    point: there is nothing they can usefully do next.
  - `vta` and `vtc` never construct an SDK `SessionStore`; they use the
    fjall-backed `KeyspaceSessionStore`, and their keyring use is the seed
    store, one of eight `[secrets] backend` options. Which one is in play
    is not known until config loads, long after `main` starts, so hard
    failing there would break every deployment on aws/gcp/azure/vault/k8s
    running on a host with no credential store — the normal server shape.
    They get `warn_store_unavailable`, and `KeyringSeedStore` — which
    already failed closed — now says which subsystem broke rather than
    "failed to create keyring entry".

  The second half is `FileBackend`. `default_backend` ended in an
  `#[allow(unreachable_code)]` fallback into it whenever no backend feature
  was enabled, writing the admin private key to `sessions.json` as
  plaintext at the process umask, announced by a WARNING on every access —
  which is to say, invisible. `pnm`'s own bootstrap-secrets path has always
  used 0600; the inconsistency was inside one tool.

  That fallback is gone. A build with no session store gets `RefusingBackend`,
  which refuses to save rather than inventing somewhere to put a private
  key. `FileBackend` is now reachable only by explicit choice — the
  `config-session` feature, or `VTI_SECURE_STORE=file` at runtime — and
  creates its file at 0600 inside a 0700 directory *before* writing, since
  writing and then hardening leaves a window at the umask. An existing
  world-readable file from an older build is re-hardened on the next write.

  The runtime override exists because requiring a rebuild to run on a
  headless host creates pressure to disable the check rather than make a
  choice. It parses strictly: `os` or `file`, and anything else — including
  a near-miss like `plaintext` — resolves to neither and refuses. Asking
  for `os` on a build with no `keyring` feature refuses too, rather than
  quietly substituting a file.

  One explanation now serves every tool, in `vta_sdk::secure_store`, taking
  the error as `Display` so it is available without the `keyring` feature —
  OpenVTC renders the same text and honours the same override, which was
  the stated goal: identical secret handling across vta, pnm, openvtc and
  vtc, hard failure rather than a fallback to open text files.



## [0.26.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.25.1...vta-sdk-v0.26.0) — 2026-08-20


### Added

- **service**: Retire an orphaned webvh slot, on evidence rather than assertion ([#1022](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1022))

`vta/webvh/servers/reconcile` names two divergences and repairs
  neither, deliberately — they want opposite remedies. This implements the
  remedy for one: the orphan, a slot a hosting server serves for this VTA
  that the VTA has no record of.

  Nothing could repair that state, and the reason is structural. Every
  delete addresses a DID through its local record, which is what says
  which server to talk to and which keys to sign with; an orphan is
  defined by that record's absence, so the lookup fails before a request
  leaves the VTA. Nor can the caller go around it — the VTA holds the host
  credentials. A slot both parties can see, and neither can remove.

- **service**: The vta/services task family, and the twenty routes it supersedes ([#1017](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1017))

* feat(service): the vta/services task family, one verb per task

  Eight handlers covering what twenty `/services/*` REST routes did. The
  operations are untouched — `operations::protocol::*` already implements each
  transport — so this is the parameterised door onto them, not new logic.

  `service` names the transport and `config` carries its settings, so the fan-out
  happens here rather than on the wire. That is what keeps a fifth transport to a
  config variant instead of four new specs.

  **The drain guard is the part that matters.** Tearing down a mediator discards
  whatever is in flight through it, so `disable`/`update`/`rollback` on didcomm
  pass a `DisableTransport` that decides whether the 1-hour floor applies. The
  REST route hardcodes `Rest` and the DIDComm handler hardcodes `Didcomm`,
  because each IS that path; a trust task is not, so it reads the arrival
  transport from the dispatch spine.

  The spine records confidentiality, not binding: DIDComm and TSP are both
  `EndToEnd` and it cannot tell them apart. `EndToEnd` therefore maps to
  `Didcomm`, which OVER-applies the floor to a TSP-carried disable that does not
  strictly need it. Deliberate: under-applying tears down the mediator a request
  arrived through and discards the reply to the very task asking for it, while
  over-applying only delays a teardown the operator can repeat. The ambiguous
  case takes the cheaper mistake.

  Three shapes the generated types forced, each documented where it lands:

  - `ServiceMutationResult` and `RollbackKind` are duplicated per family —
    identical shapes, distinct types. Mutation results round-trip through the wire
    form rather than being hand-copied three times; rollback kinds go through a
    macro that names the variants, so a divergence is a compile error.
  - Rollback may write nothing. Its `noOp` arm has no `logEntryVersionId`, which
    is why it has its own result type, and the witness uses exactly that arm.
  - `handshake_timeout_secs` is `NonZeroU64` — the schema's `minimum: 1` — so the
    default is constructed, not unwrapped.

  **Operation futures are boxed, and that is load-bearing.** These handlers fan
  out to four sizeable futures, awaited inside a dispatch match that already
  carries every other task's state machine. Inlining them grew the frame past the
  default 8 MiB stack and aborted an unrelated mock_vta test with a stack
  overflow — which reads as infinite recursion and is not.

- **sdk**: Hold one idempotency key across every attempt of an operation ([#1012](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1012))

The VTA deduplicates keyed Trust Tasks on an `idempotencyKey` ([#1011](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1011)).
  That only helps if the retry carries the *same* key as the attempt it is
  retrying — and a hand-rolled retry loop structurally cannot do that,
  because it re-invokes a client method that builds a fresh document each
  time. Minting the key inside the method has the identical problem the
  envelope id already has: attempt two gets a new one, the VTA sees an
  unrelated request, and the second durable effect happens anyway.

  So the key has to be scoped *outside* the call. `VtaClient::idempotent`
  mints one, holds it in a task-local for the duration of a closure, and
  retries transient faults inside that scope:

      let key = client.idempotent(|| client.create_key(req.clone())).await?;

  Every dispatch the closure makes carries the same key. A task-local
  rather than a parameter because it has to reach all twenty-odd typed
  methods without changing twenty signatures, and because it is genuinely
  ambient — it belongs to the operation, not the call.

  The key is attached only when the task is one a second execution would
  actually harm (`retry_safety`); attaching it to a read would cost the
  VTA a dedup record and buy nothing. It goes top-level beside `id`, where
  the VTA reads it from `TrustTask::extra` and a Data-Integrity proof
  covers it — so a relayer cannot rewrite it to split one operation
  into two.

  ## One retry owner

  Retry layers compose badly. The messaging delivery layer already retries
  a durable outbox with backoff underneath this, so an application loop on
  top multiplies attempts against a server that dedups at neither. This is
  the application-layer owner: bounded at 3 attempts, backed off, and
  honouring the server's `retryAfter` up to a 30s cap — an unbounded wait
  on a server-chosen value is a stall the server can trigger at will.

  Callers should use it *instead of* their own loop, not around one.

  ## BREAKING CHANGE

  `VtaError` gains an `Unavailable { retry_after }` variant (exhaustive
  enum), reported by cargo-semver-checks so the release moves the
  compatibility field rather than shipping it as a patch.

  It is typed rather than folded into `Protocol(String)` because it is the
  one wire rejection meaning "ask again" rather than "this failed" — the
  idempotency layer returns it while a first attempt on the same key is
  still running. A retry loop reading it as terminal gives up on precisely
  the answer it was told to wait for. The REST leg parses the error
  document before the status (R3.7), so without this the `unavailable`
  code collapsed to a string and its 503 never surfaced.

- **sdk**: Classify what a lost reply costs every Trust Task ([#1010](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1010))

A client that retries a timed-out request is doing the right thing — the
  dominant transport fault is a request that never arrived. The dangerous
  case is the other one, where the VTA processed it and only the reply was
  lost, and whether that is harmful depends entirely on the operation.
  Deleting an already-deleted DID is free; creating a second auto-assigned
  `did:webvh` is not, because the first stays published in the log with
  nobody holding a reference to it.

  Callers currently cannot tell those apart, so they guess. This adds the
  property as data: `RetrySafety` over all 148 URIs in `ALL_URIS`, with a
  census test that fails if a task joins the catalog unclassified — the
  same discipline that pins `REST_ROUTED_URIS`.

  Four classes, drawn around the question a retry layer actually asks:

  - `ReadOnly` — no durable effect.
  - `RetrySafe` — mutating, but a repeat is harmless: it either converges
    on the same end state (revoke, disable, delete) or leaves an inert,
    self-expiring duplicate (a spare auth challenge). Deliberately not
    named "idempotent", because the second half is not.
  - `Keyed` — non-convergent: a repeat leaves a second durable artefact
    that persists and matters. Needs an idempotency key.
  - `KeyedSecret` — as `Keyed`, but the response carries secret material,
    so the response must never be cached. Deduping the effect without
    turning a dedup store into a second place mnemonics and sealed
    bundles live.

  That last class is the one worth arguing about. Result-caching
  idempotency wants to replay the stored response, and for
  `seeds/export-mnemonic`, `backup/complete-export` and
  `provision/integration` that would mean persisting the secret a second
  time, indefinitely, to serve a retry. The effect is still deduped; only
  the replay is refused.

  Where convergence is not obvious from an operation's contract it is
  classified `Keyed` rather than `RetrySafe`. The asymmetry is nearly
  free — an over-classified task costs one dedup record, while an
  under-classified one loses the protection in exactly the rare case the
  table exists for.

  Classification alone gates nothing: it changes how a *keyed* request is
  handled, and a request carrying no key behaves exactly as it does today
  on every task in the table. Nothing consumes this yet; the VTA-side
  dedup store and the client-side key are the follow-ups.

- **service**: Signal every superseded REST route, from one layer ([#1007](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1007))


### Fixed

- **sdk,service**: Serve and use the Trust-Task path the binding asks for ([#1020](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1020))

`trust-tasks-https` POSTs to `<serviceEndpoint>/trust-tasks`, where
  `serviceEndpoint` is what a VTA advertises on its service entry. Every
  deployment example advertises an ORIGIN — `https://trust.example.com`,
  `http://localhost:3000` — so a client built from the published binding asked
  for `/trust-tasks` and got a 404. Ours worked only because `vta-sdk` hardcoded
  `/api/trust-tasks` and this service happened to serve the same prefix.

  Two implementations agreeing by convention is not a contract; it hides the
  absence of one from the only people who would notice — which is why this
  survived until someone read the binding rather than the code.

  The underlying defect was never the path. Nothing defined what the advertised
  endpoint DENOTES, so the two clients composed it differently and both could not
  be right: the SDK appended `/api/trust-tasks`, the binding appended
  `/trust-tasks`. Settled, per Glenn: **serviceEndpoint is the Trust-Task base**,
  and the binding's suffix is the contract.

  - **The service serves both.** `/trust-tasks` alongside `/api/trust-tasks`, one
    dispatcher. This is what makes the change safe: for an origin-advertising VTA
    the Trust-Task base IS the origin, so every existing advertisement becomes
    conformant with no operator touching anything.
  - **The SDK moved to `<base>/trust-tasks`.** That is the half that makes the
    contract real rather than aspirational, and it is safe against any VTA that
    has taken the change above.
  - **`/api/trust-tasks` is marked superseded**, so the metric that governs every
    other retired route decides when it goes. Its successor is a PATH, not a task
    URI — the one row in that table where the successor is not a
    `trusttasks.org` URI, because what replaced it is a spelling rather than an
    operation.

  Moving the SDK surfaced a second hand-built call site: `backup_descriptors.rs`
  formatted `{base}/api/trust-tasks` itself instead of going through `rpc_tt`,
  which is exactly why it kept the legacy prefix after the shared path moved.

  Tests pin that both spellings reach the same dispatcher AND fail identically
  when unauthenticated — a divergence there would mean a conformant client and
  ours behave differently, which is the thing being fixed. 26 mocks across
  client_rest and auth_light_rest move with the client.

  Still to do, and deliberately not here: specifying what the Trust-Task service
  entry means, so this is a contract rather than a second convention. That is a
  spec-registry change.

- **tee**: Bootstrap 410 and vsock enotconn ([#1003](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1003))

* fix(tee): retry transient ENOTCONN on first vsock config-overlay read

  tokio-vsock can report a stream connected just before Nitro finishes the
  nonblocking handshake, so the very first read on a fresh vsock:5800
  connection to the parent config server can return ENOTCONN even though
  the parent is listening and ready. Retry only that specific transient
  error kind with a short delay; any other I/O error still fails closed
  immediately, and the existing overall READ_TIMEOUT deadline still
  bounds the whole fetch.

  Adds positive (retries ENOTCONN then succeeds) and negative (does not
  retry PermissionDenied) unit tests against the inner read loop.

- **sdk/service**: Take trust-tasks-rs 0.11, and fix the four defects it exposes ([#1015](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1015))

* build(deps): move to trust-tasks-rs 0.11 and affinidi-messaging-sdk 0.19.9

  trust-tasks-rs 0.11 carries the vta/services/* families this branch implements.
  The move needed affinidi-messaging-sdk to go first — acl_setup hands a
  MediatorAcl to TrustTasks::account_update, so two semver-incompatible copies of
  trust-tasks-rs made that a type error rather than a link. That landed as
  affinidi-tdk-rs#717 and published as 0.19.9.

  vta-sdk builds clean on this. The workspace does NOT yet: vtc-service still
  hits a duplicated TrustTask<Value> because the trust-tasks sibling crates
  (trust-tasks-didcomm, -https, -proof, -tsp, -capability-client, -didcomm-v1)
  changed their requirement to 0.11 without moving their own versions, so
  crates.io still serves tarballs built against 0.9. dtgwg-trust-tasks-tf's
  release/siblings-on-0.11 fixes that; this branch waits on it.

- **sdk**: Build these two task payloads from their typed bodies ([#1005](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1005))

`get_key_secret` and `list_dids_webvh` were the last two `rpc_tt` call sites
  constructing their payload as a hand-written `serde_json::json!` literal, so
  they emitted `key_id`, `context_id` and `server_id` — snake_case, against a
  SPEC §4.10 contract that says lowerCamelCase.

  The earlier casing fold could not reach them by construction: it rewrote
  structs via `rename_all`, and a literal has no struct to fold. Nothing was
  broken, because `GetKeySecretBody` and `ListDidsWebvhBody` both carry
  `#[serde(alias = "…")]` for the old spelling — but the SDK was emitting a
  non-canonical spelling of its own published contract, and a consumer generated
  from the schemas would not have recognised it.

  Building the typed body instead means the wire spelling now comes from the same
  struct the schema is generated from, so the two cannot drift again. This is
  what the earlier fold's "known gap" note pointed at.

  `list_dids_webvh` gains a second, smaller correctness win: the literal emitted
  `"context_id": null` for an absent filter, while `ListDidsWebvhBody` carries
  `skip_serializing_if = "Option::is_none"` and omits the key entirely.

  `list_dids_webvh_filters_by_context` asserted the old spelling and now asserts
  `contextId`/`serverId` — the test is the proof the emitted wire actually
  changed, not just the source.

- **wire**: Emit canonical lowerCamelCase on Trust Task payloads, accept snake_case ([#1000](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1000))

* fix(wire)!: emit canonical lowerCamelCase on Trust Task payloads, accept snake_case

  SPEC §4.10 makes lowerCamelCase the wire contract for Trust Task payload
  members. 53 wire structs emitted snake_case, so every consumer generated from
  the published schemas disagreed with what this agent actually sends — and the
  disagreement was invisible until someone wrote a client against the spec.

  The fold is Postel's. `rename_all = "camelCase"` changes what is emitted;
  a per-field `alias` keeps the previous spelling accepted on intake, so a
  producer written against the old wire keeps working while it migrates. 126
  fields carry an alias.

  **Scope is deliberately narrow, and three exclusions are not oversights:**

  - **Config (`setup/from_toml.rs`)** is TOML, where snake_case is idiomatic and
    is not a wire at all.
  - **Persisted stores and the backup file format** (`backup_management/types.rs`,
    `drain_store.rs`) are read back from disk. Re-casing those would fail to read
    data already written — a worse bug than the one being fixed. Note that
    `WebvhDidRecord` *is* both wire and persisted: it is folded, and reads of
    existing snake_case records keep working precisely because of the aliases.
  - **`protocols/credential_exchange.rs`** carries OID4VCI and OID4VP structures
    (`vp_token`, `credential_offer`, `dcql_query`). §4.10 requires externally
    owned names to be carried verbatim, never re-cased. The conformance harness
    caught this when a first pass re-cased `vp_token`, which is exactly what that
    test is for.

  REST request/response bodies (`routes/`, `client/types.rs`, `protocol/`) are a
  further 54 structs with the same problem. They are left for a separate change:
  unlike task payloads, no published schema pins their casing, and changing what
  they emit breaks readers that have no alias to fall back on.

  Thirteen integration assertions read the old spelling and now read the new one.
  Full suite green: 823 lib, 119 api_integration, 90 conformance, plus the rest.

  * style: wrap the serde attributes the casing fold widened

  Adding a per-field `alias` pushed several `#[serde(...)]` attributes past the
  line width, so rustfmt wants them broken across lines. No semantic change —
  `cargo fmt --all` output, nothing hand-edited.



## [0.25.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.25.0...vta-sdk-v0.25.1) — 2026-08-18


## [0.25.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.24.0...vta-sdk-v0.25.0) — 2026-08-17


### Added

- **vta-keys**: Add non-extractable internal signing keys ([#995](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/995))

An ordinary VTA key is BIP-32 derived, so anyone holding the 24-word mnemonic
  can reconstruct it offline. That is what makes the VTA recoverable, and equally
  what makes "the operator cannot obtain this key" false — the second limb of what
  eIDAS calls sole control.

  An internal key is generated from the system CSPRNG, has no derivation path, and
  is never returned by any surface. The VTA acts only as a signing oracle for it.

  Deliberately not a flag on the imported-key path. That path wraps its secrets
  under a KEK derived from the master seed (derive_kek(seed, salt)), so a
  non-extractable flag on it would be decorative: the boundary it claims to
  enforce has already been walked around. Internal keys get their own keyspace,
  INTERNAL_KEYS, with no seed involvement at any point, and that keyspace is in
  EXCLUDED_FROM_BACKUP by design — a backup carrying it would be an export of keys
  the VTA promises never to export, and restoring it elsewhere would clone a
  signer.

  Refused for did:webvh log entries, enforced in code rather than left to
  guidance. WebVH is append-only and each entry is authorised by the update key
  the previous entry named; an unrecoverable update key means that if storage is
  lost the DID can never be updated again by anyone, permanently, and every
  integration pinned to it is stranded. Credentials can be re-issued, an
  append-only identity log cannot. Internal keys remain fine as a signing
  verificationMethod inside a published document, where loss costs the ability to
  produce new signatures rather than control of the identity.

  The export refusal is not a permission check — admin is not a bypass, because
  the value of the origin is that no caller holds this power. There are two
  refusals (an early return and an in-match arm); removing either leaves the other,
  and removing both does not compile, since the match over KeyOrigin becomes
  non-exhaustive. An export path cannot silently reopen.

  Operator surfaces carry the cost prominently: `pnm keys create --internal`
  prints what is lost and requires the operator to type a confirmation phrase
  rather than mash y, the response repeats the warning, and docs/02-vta/
  internal-keys.md covers when to use one, what actually protects it (enclave
  measurement + KMS, not a mnemonic), and the two things that genuinely destroy
  it.

- **vta-service**: Present ISO mdoc credentials over OID4VP ([#993](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/993))

* feat(vta-service)!: present ISO mdoc credentials over OID4VP

  Completes mdoc support. A VTA could receive, verify and store an mdoc; it could
  not present one. This is the last piece, and it needed three things the other
  formats do not.

  An OID4VP session on the query wire. An mdoc's holder binding is a DeviceAuth
  signature over an ISO 18013-7 SessionTranscript, whose handover is
  [clientId, responseUri, nonce, mdocGeneratedNonce]. Two of those exist only in
  an OID4VP exchange, so a verifier that wants an mdoc supplies them; QueryBody
  gains an optional oid4vp_session carrying OID4VP's own field names, so a
  verifier can copy them out of its authorization request unrenamed.

  Absent, an mdoc is not offered at all rather than offered unbound. A DeviceAuth
  over invented handover values verifies nowhere and, worse, looks bound. The gate
  lives in match_held so matchable and presentable stay the same set: a
  matched-but-unpresentable credential bails the entire vp_token, not just itself,
  taking every other credential the verifier legitimately asked for with it. A
  mutation removing the gate fails the test that pins this.

  Holder identity that is key-shaped. ConsentGrant.holder_did becomes
  HolderIdentity::{Subject, DeviceKey}: every other format names a subject DID,
  while an mdoc names a device key discovered at receive. Both resolve to a
  did:key because ConsentRecord::verify_proof binds the proof's
  verificationMethod to the data subject — the variant records provenance that
  would otherwise be silently lost, not a different kind of value.

  A P-256 consent receipt. The device key signs its own receipt under
  ecdsa-jcs-2019 (affinidi-data-integrity 0.7.10), where every other format uses
  eddsa-jcs-2022. Signing the receipt with some other key would break the
  verificationMethod binding above; that is why the cryptosuite was added upstream
  rather than worked around here.

  Presentation itself is not a present_single arm: an mdoc vp_token entry is
  base64url CBOR of a DeviceResponse, not a W3C VP object, so present_mdoc sits
  beside it. Selective disclosure is by omission — only the [namespace, element]
  paths the query asked for are included.



## [0.24.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.23.3...vta-sdk-v0.24.0) — 2026-08-16


### Added

- **vtc**: Let an applicant poll a join without knowing its request id ([#985](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/985))

The status poll exists so an applicant can find out what became of a join
  the community never volunteered an answer for. It could not be used for
  that.

  The id it takes is the *community's*, minted here on submit and learned by
  the applicant from the first correlated reply. An applicant that never
  received that reply — the exact failure the poll is meant to recover from
  — holds only the id of the document it sent, which this VTC has never
  heard of, and gets `not found` for it. So the poll worked whenever it was
  not needed and failed whenever it was.

  Downstream the two recovery paths shared the blind spot and failed
  together: OpenVTC gates polling on having a confirmed id, and its other
  recovery (collecting stored mail) is empty once the mail has been acked
  and deleted. The record then sits Pending forever with no way back —
  OpenVTC/openvtc#221, where the only fix was hand-editing a config file.

  `requestId` is now optional. Omitted, it means "what is my open request?",
  and the community resolves it from the authenticated applicant. That is
  safe and unambiguous for the same reason the dedup on submit is: at most
  one request per applicant is open at a time, and the applicant is already
  proven by the authcrypt sender over DIDComm/TSP. No new auth surface, no
  new route, no new domain tag — the id simply stops being the only way to
  name a request.

  The response has always carried `requestId`, so one id-less poll also
  repairs the applicant's record and every later poll can quote it. That is
  what turns this from a query into a recovery.

  `find_open_request` is now `pub(crate)`: it was the dedup's private
  helper, and it is the same invariant both callers rely on.

  REST keeps requiring the id — it is a path segment there, and the stranded
  case is a messaging one. Worth revisiting if a REST applicant ever hits it.



## [0.23.3](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.23.2...vta-sdk-v0.23.3) — 2026-08-14


### Added

- **nitro**: Un-bake tenant config, deliver to the enclave over vsock ([#939](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/939))

* feat(nitro): un-bake tenant config, deliver to the enclave over vsock

  The Nitro enclave image no longer bakes tenant config.toml into the EIF, so one image (one PCR0) serves every tenant. The entrypoint fetches a versioned config envelope from the parent over vsock:5800 (bounded connect/read timeouts, 1 MB size cap, version check), fails closed unless VTA_ALLOW_DEFAULT_CONFIG=true, and writes /etc/vta/config.toml before start. Adds jq to the runtime; documents the KMS-policy isolation requirement and the tee-mode enforcement floor.



## [0.23.2](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.23.1...vta-sdk-v0.23.2) — 2026-08-14


## [0.23.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.23.0...vta-sdk-v0.23.1) — 2026-08-14


### Added

- **webvh**: Find DIDs a host serves that this VTA has no record of ([#976](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/976))

A DID can exist on a hosting server and nowhere in the VTA that owns it. The
  delete path says so out loud: `delete_did_webvh` calls the host first and, when
  that call fails, logs "continuing local cleanup but DID is now orphaned on the
  daemon" and removes the local record anyway. The host keeps serving a DID whose
  controller has discarded its keys, and nothing since then could tell you.

  Found the hard way: the hosting UI listed a DID, a delegated edit against it was
  refused with `did not found: SCID … not found`, and from the outside that reads
  as lost keys rather than an orphan.

      pnm did-mgmt dids reconcile --server primary

  Read-only, and repairs nothing on purpose — a host-only entry wants removing at
  the host, a local-only entry wants its publish retrying, and neither is safe to
  infer from a list. Naming them is the job.

  **Only the VTA can answer it.** The operator holds no credentials for the
  hosting server; the host has no view of the VTA's records. So the VTA
  authenticates with its own credentials, reads `GET /api/dids?owner=<its own
  DID>`, and compares against its local records.

  Three decisions worth the reviewer's attention:

  - **`owner` is always sent**, though the endpoint allows omitting it. A VTA that
    administers its own host *is* an admin caller, and the host answers an admin
    who names no owner with every DID on the server — reporting every other
    tenant's DID as missing locally.
  - **Matched on the host's slot id, not the DID.** A slot reserved but never
    published to has no DID at all and is exactly as orphaned as one that was.
    Pinned by a test.
  - **Super-admin, and DIDComm-only registrations are refused.** The host has no
    notion of VTA contexts, so its listing cannot be filtered by
    `has_context_access` the way `dids list` filters local records — and scoping
    the *result* instead would hide orphans from everyone, since an orphan has no
    local record to carry a context. The host's listing is REST-only, so against a
    DIDComm-only server this errors rather than returning an empty diff: "nothing
    to report" is the one wrong answer available, because it is the answer an
    operator stops looking after.

  ## The registry cost, stated plainly

  This adds one URI — `vta/webvh/servers/dids/0.1` — that the published registry
  has no spec for, so it lands on **both** drift registers: the per-family census
  in `vtc-service` (spec/vta 36 → 37) and the per-URI
  `UNSPECCED_DISPATCHED_URIS` in this crate, whose own rule reads "author the spec
  upstream — growing the allowlist is the wrong fix".

  It is added knowingly. The spec cannot come first from inside this repo: it
  needs a PR to trustoverip/dtgwg-trust-tasks-tf and a `trust-tasks-rs` release
  before the URI resolves, which is how every entry on that list arrived. The
  disposition is **spec under `vta/`**, recorded in `registry-drift-triage.md`
  beside `servers/{list,register,remove}` and for the same reason: the subject is
  the VTA's own view of a host it uses, and `did-management/did/list/0.1` is the
  host's listing rather than the comparison against local records. The nearest
  sibling shows the way out — `servers/domains/0.1` relays the same host's domain
  view, went upstream as dtgwg-trust-tasks-tf#171, and is on neither list as a
  result.

  The alternatives were weighed and are worse: a REST-only route is unreachable
  from a TSP-transport CLI, and folding this onto `webvh/dids/list/1.0` makes a
  local read do network I/O and grows a response shape most callers never want.

  The `did-hosting-ui` half — the warning beside the delegated-edit button, and
  the hint that names this command when the agent answers "not found" — is
  affinidi/affinidi-webvh-service#163.



## [0.23.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.22.0...vta-sdk-v0.23.0) — 2026-08-12


### Added

- **did-webvh**: Let a minted DID advertise TSP at the VTA's mediator ([#959](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/959))

A VTA-minted DID could never advertise TSP, whatever the VTA's own config
  said. `add_mediator_service` publishes the VTA's mediator as a
  `DIDCommMessaging` service and nothing else, so a caller wanting `#tsp`
  had to hand-build the service entry and pass it through
  `additional_services` — which means knowing the mediator DID, the one
  thing `add_mediator_service` exists so a caller does not have to know.
  Nobody did, so every persona-shaped identity is DIDComm-only by
  construction, and the both-ends transport rule can never resolve to TSP
  for one. TSP could be enabled end to end and the intersection would still
  be DIDComm.

  Surfaced by OpenVTC #211, where a join failed at the mediator and the
  applicant persona's document turned out to carry exactly one service
  entry.

  Adds `add_tsp_service` to the create-DID wire, honoured by
  `with_tsp_service` in `did_webvh/document.rs`. The entry points at the
  same mediator the DIDComm entry names — TSP advertises a mediator DID,
  not a transport URL (D8) — using the fragment and type the setup path and
  the runtime `services tsp enable` patcher already emit, so a document
  minted here, minted at setup, or patched later are the same shape.

  Two gates, neither redundant. The caller's flag is opt-in and
  deliberately not implied by `add_mediator_service`: a DID advertising a
  transport its holder cannot decode is unreachable over that transport,
  and only the caller knows whether the client behind the DID reads TSP
  frames. Ours is `[services] tsp` plus a configured mediator: a VTA whose
  own stack does not run TSP must not mint documents claiming it does,
  which is the failure this prevents rather than spreads. A caller-supplied
  `TSPTransport` entry wins over the injected one — matched on the service
  `type`, never the `#id` fragment.

  Additive on the wire in both directions: `skip_serializing_if` on the
  request and `Option` on the body, so an unset field serialises exactly as
  before and a VTA that predates it ignores the key.



## [0.22.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sdk-v0.21.21...vta-sdk-v0.22.0) — 2026-08-12


### Fixed

- **vault**: Send entryId on vault release, from both the CLI and the MCP bridge ([#948](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/948))

* fix(vault): use entryId instead of id in vault release payload

  cmd_vault_release was constructing the vault/release/0.1 Trust Task
  payload with key `id`, which fails schema validation. The schema
  requires `entryId` (matching VaultReleaseBody's camelCase
  serialisation on the server side).

- **provisioning**: Relay the holder's bootstrap VP as raw JSON ([#949](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/949))

A relayer is usually not the holder — the air-gap onboarding flow exists
  precisely so it isn't — so `pnm bootstrap provision-integration` forwards
  a document some other process signed. It parsed that document into a
  typed `BootstrapRequest` and let serde re-render it on the way out, so
  the maintainer verified bytes the holder never signed. Both transports,
  every relayed request.

  Same defect as #946 one layer up, and with the same trigger: #917 moved
  `ask.type` to the 0.2 camelCase tag, so a holder on vta-sdk < 0.21.11
  (did-hosting `VTI-Cypress-RC-1` among them) has its own valid signature
  rewritten in transit and rejected as a forgery at the far end. #946 fixed
  the two maintainer-side surfaces that re-serialised; this is the client
  side of the same rule, and the two together close the flow.

  `ProvisionIntegrationRequest.request` and `provision_integration_didcomm`
  now take `serde_json::Value`. **Breaking** for anything constructing that
  struct. Callers that signed the VP themselves — every SDK runner — go
  through the new `BootstrapRequest::to_signed_wire_value`, where serde
  output and signed bytes are the same document by construction; pnm keeps
  a typed view purely to read `contextHint` and relays the raw JSON.

  `provision_integration_didcomm`'s doc comment already promised the VP was
  "left byte-identical either way". It now is.

  The existing relay tests could not have caught this: they assert the body
  carries `serde_json::to_value(&vp)`, which is the SDK's rendering
  compared against itself and true however badly the relayer mangles a
  foreign document. The new test starts from a VP this crate did not
  render, relays it under both spec versions, and requires it to arrive
  byte-for-byte and still verify. It also asserts the fixture actually
  diverges from this crate's serde output, so it fails loudly rather than
  going quietly vacuous if the casings ever converge.

- **provisioning**: Verify the bootstrap VP as received, not re-serialised ([#946](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/946))

`vta bootstrap provision-integration` and `POST /bootstrap/provision-integration`
  rejected a validly-signed request from any holder on vta-sdk < 0.21.11:

      Error: verify BootstrapRequest: proof verification failed:
      verify VP: signature invalid for cryptosuite EddsaJcs2022

  Both called `BootstrapRequest::verify()`, which re-serialises the typed
  struct and re-imposes this crate's casing on the bytes the holder signed.
  #917 flipped `ask.type` to the 0.2 camelCase tag (`templateBootstrap`),
  so a 0.1 holder's `TemplateBootstrap` — accepted on the way in by the
  serde alias, then re-emitted camelCase on the way to the verifier — no
  longer matched its own signature. The failure is indistinguishable from
  a forgery, which is what makes it expensive to diagnose in the field.
  did-hosting `VTI-Cypress-RC-1` pins vta-sdk 0.21.9 and hits this on
  every offline provision.

  #917 fixed exactly this defect at the Trust-Task handler and the DIDComm
  handler already did the right thing; the offline CLI and the REST route
  were the two surfaces left behind. Both now go through `verify_value`
  over the bytes as received, which is what its own docs require of any
  surface taking a request from elsewhere. The REST body consequently
  carries `request` as raw JSON — deserialising it into the typed struct
  at the extractor is what discarded the signed bytes. `deny_unknown_fields`
  still rejects smuggled fields, one layer in, inside `verify_value`.

  Tests cover the direction that was missing. #917's fixture signed the
  0.2 casing against a 0.2 maintainer; nothing exercised an *older* holder
  against a current one, which is the far commoner deployment shape. Added
  a PascalCase-signed fixture at both layers, plus a test pinning that
  `verify()` breaks such a request — so a call site reverting to it fails
  rather than shipping.

  Note for follow-up: the relayer has the same defect one layer up.
  `ProvisionIntegrationRequest.request` is a typed `BootstrapRequest`, so
  `pnm bootstrap provision-integration` re-serialises a request file before
  sending it (both transports), and the maintainer never sees the signed
  bytes. `provision_integration_didcomm`'s doc comment already claims the
  VP is "left byte-identical either way", which the code does not honour.
  Fixing it changes a published vta-sdk struct field, so it is deliberately
  not bundled here.


