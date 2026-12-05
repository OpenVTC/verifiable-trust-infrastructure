# vti-webauthn

WebAuthn for the Verifiable Trust Infrastructure, in two parts:

- **`rp`** — a passkey relying party: registration and authentication
  ceremonies (WebAuthn Level 3 §7.1 / §7.2), the options sent to browsers, and
  the stored credential record. Ed25519 (COSE -8), ES256 (-7) and RS256
  (-257) verified, over aws-lc-rs — RS256 for credentials already registered
  only: new registrations are offered ES256 and EdDSA; CBOR through ciborium behind a bounded scanner. No
  OpenSSL. It replaced `webauthn-rs` 0.5 in the VTA and the VTC, keeping the
  JSON browsers exchange and the stored records byte-compatible (pinned by
  `tests/rp_compat.rs` against fixtures captured from that code).
- the **DID-VM-resolved assertion verifier** (crate root), below.

## See also

- **[`examples/vta-auth-demo/`](../examples/vta-auth-demo/)** — a
  static-file browser harness for exercising the VTA's passkey login
  end-to-end. Drives the WebAuthn API against the verifier in this
  crate.

This crate verifies WebAuthn (FIDO2 / passkey) assertions where the
credential's public key is resolved from a **DID Document
`verificationMethod`**, not from a server-side credential store.

## When you want this crate

- You have a DID document with one or more passkey VMs (multicodec
  `0x1200` P-256 multikeys).
- A browser produced a WebAuthn assertion claiming to be from one of
  those VMs.
- You want to verify the assertion *without* maintaining a server-side
  passkey registry — the DID document is the source of truth.

If you have a traditional service-managed passkey flow (operator
registers credentials in the service's own database), use `rp`.

## Quick usage

```rust,ignore
use vti_webauthn::{
    AssertionPayload, VerifierConfig, verify_assertion,
};

let config = VerifierConfig::from_public_url(
    "https://control.example.com",
    /* require_uv */ true,
)?;

let payload = AssertionPayload {
    credential_id: /* from inbound assertion */,
    authenticator_data: /* … */,
    client_data_json: /* … */,
    signature: /* … */,
    verification_method: "did:webvh:vta.example.com:alice#passkey-abc".into(),
};

let verified = verify_assertion(
    &payload,
    /* expected_challenge */ &challenge_bytes,
    &my_resolver,
    &config,
).await?;

assert!(verified.user_present);
```

## Design notes

See `docs/05-design-notes/vti-webauthn-crate-design.md` in the parent
workspace for the design rationale, verification algorithm, and the
v0.1 ↔ v0.2 scope cut.

## Status

Both parts are implemented and used by `vta-service` and (through
`vti-passkey`) `vtc-service`.

### `rp`: what is checked, and the decisions

Registration: the credential `type`, `id` = `rawId` = the attested credential
id (1–1023 bytes), `clientDataJSON` (`type`, the challenge in constant time,
the origin as a tuple, `crossOrigin` not true, `topOrigin` absent or the RP's
own), the RP ID hash, UP, UV when the ceremony requires it (the default), BS
only with BE, attested credential data present, no trailing bytes, the COSE
key well formed (an Ed25519 point canonically encoded and not of small order,
a P-256 point on the curve, an RSA modulus of 2048–8192 bits) and of an algorithm the ceremony offered, the exclude list,
and the attestation statement.

Algorithms: the default creation options offer ES256, then EdDSA. RS256 is
offered to no new credential — a registration finishes only with an
algorithm its ceremony offered — but an RS256 credential registered before
still authenticates.

Attestation: conveyance is always `none`, and there are no trust anchors.
`none` is accepted with an empty statement; `packed` self-attestation is
verified; a statement with
a certificate chain (`packed` x5c, `fido-u2f`, `tpm`, `android-key`,
`android-safetynet`, `apple`) is accepted but **not verified**, and recorded
as no attestation — the credential is trusted as any `none` credential is.
An unknown format is refused. Verifying chains against trust anchors (FIDO
Metadata Service roots) would plug in at `attestation::verify`, the one
function deciding what a statement proves (see the `rp` module docs).

Authentication: the credential is one the ceremony allowed (`id` = `rawId`),
and the only allowed credential with that id,
`clientDataJSON` as above with `webauthn.get`, the RP ID hash, UP, UV when
required, BS only with BE, BE never 1 → 0 (0 → 1 allowed, as an authenticator
starts syncing), no trailing bytes, the signature (Ed25519; ES256 DER;
RS256 PKCS#1 v1.5), and the counter: an error when either the stored or the
presented counter is non-zero and the presented one is not greater.
`userHandle` is not read: stored records carry no user handle to compare it
with.

Single use is enforced by the API: a finish accepts a ceremony's state only
as a `ceremony::Taken`, which only `ceremony::take` makes — an atomic
read-and-delete from the host's `CeremonyStore`, then the expiry check — so a
ceremony cannot be finished from a copy still stored, and of concurrent
finishes exactly one gets the state (`vti_passkey::store::finish_registration`
/ `finish_authentication` do it for its stores; `KeyspaceCeremonies` for a
host's own records). The one exception,
`RelyingParty::verify_assertion_over_external_challenge`, is for a challenge
a protocol fixes and whose record the caller consumes. The caller must
refuse to store a registered credential whose id is already registered in any
of its stores (WebAuthn L3 §7.1 step 26; `vti_passkey::store::credential_registered`).
Stored keys that fail these checks still load and round-trip but are never
verified against. CBOR maps are capped at 32 entries.

## License

Apache-2.0
