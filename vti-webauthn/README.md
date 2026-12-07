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

Attestation: a registration asks for the conveyance its host chooses
(`start_registration_with_attestation`, `AttestationConveyance`; `none` by
default), and whatever statement arrives is checked per WebAuthn L3 §8 and
recorded on the credential (`Passkey::attestation_info`). The relying party
**records it and never refuses a registration for its provenance** (a host
may: see *Requirements* below):

- **Cryptographically invalid statements are refused** — a bad signature, a
  certificate key that is not the credential's, a certificate AAGUID that is
  not the authenticator data's, a TPM `certInfo` / `pubArea` that does not
  match, a wrong Apple nonce or Android challenge, a malformed member; and
  ECDAA.
- **Everything else registers**, recorded `unverified` with the reason: no
  trusted root, no (or stale) FIDO metadata, metadata disabled, an
  attestation certificate off its format's profile (§8.2.1 / §8.3.1 subject,
  version, CA flag, critical AAGUID extension, TPM AIK names —
  `nonConformingCertificate`, judged only after the signature verifies), an
  algorithm not verified here (TPM SHA-1, or an unrecognised `alg`, whose
  signature is then not checked), a deprecated format (`android-safetynet`)
  or an unknown one (`compound`, …: `unsupportedFormat`), neither verified
  at all. Metadata reporting the authenticator revoked or compromised
  records it `untrusted`, whichever root its chain reached.

| `fmt` | checked | recorded |
|---|---|---|
| `none` | empty statement | `none` |
| `packed` (self) | `alg` is the credential's, signature | `selfAttested` |
| `packed` (x5c) | AAGUID extension, signature; §8.2.1 profile → (b) | chain → trust store |
| `fido-u2f` | one P-256 certificate, signature over the U2F data | chain → trust store (by key identifier) |
| `tpm` | `ver` 2.0, `pubArea` key, `certInfo` magic / type / `extraData` / name, AAGUID extension, signature; §8.3.1 AIK profile → (b) | chain → trust store |
| `android-key` | certificate key, key description (challenge, no `allApplications`, origin generated, purpose sign), signature | chain → trust store |
| `apple` | nonce extension, certificate key | chain → trust store |
| `android-safetynet` | nothing (deprecated) | `unverified` / `deprecatedFormat` |
| any other | nothing | `unverified` / `unsupportedFormat` |

Trust anchors are an `AttestationTrustStore`
(`RelyingParty::with_attestation_trust`): the FIDO Metadata Service (MDS3)
BLOB, whose JWS is verified here to the FIDO-published root embedded in the
crate (`roots/fido-mds-root-globalsign-r3.der`, GlobalSign Root CA - R3,
SHA-256 `cbb522d7b7f127ad6a0113865bdf1cd4102e7d0759af635a7cf4720dc963c53b`,
valid to 2029-03-18) and signed by a leaf named `mds.fidoalliance.org`
(configurable for a mirror: the root is a public WebPKI root, so the name is
what identifies the publisher), and operator-configured roots. Fetching the BLOB is
the host's (`vti-passkey`'s background refresh). Certificates are parsed with
`x509-parser` and every signature is verified with aws-lc-rs: ECDSA P-256 /
P-384 / P-521 with SHA-256/384/512, RSA PKCS#1 v1.5 with SHA-256/384/512
(2048–8192 bits), Ed25519; statement signatures also RSA-PSS SHA-256. SHA-1
and RSA-PSS certificate signatures are not accepted; chains are at most five
certificates, each at most 8 KiB, checked for validity at the time of
registration, basic constraints, path length, key usage and unknown critical
extensions. Revocation (CRLs) is not checked.

Requirements: `check_requirement` tests a stored record against an
`AttestationRequirement` — `any`, `attested` (verified to a metadata or
configured root), `configured` (a configured root only) or `certified`
(verified through metadata, FIDO-certified at a `CertificationFloor` or
above) — and re-checks its AAGUID against the metadata the store holds now
(`AttestationTrustStore::recheck`): a compromise reported since fails every
level, and for `certified` the current certification status replaces the
recorded one. With no current metadata (disabled, not loaded, stale, no
entry, no AAGUID) the stored record decides. No record meets anything above
`any`. The hosts enforce it (`vti-passkey`, the VTA, the VTC).

Records keep the legacy `attestation` member exactly as before and add a
`fido_attestation` member, so they still load in an earlier release (which
ignores the new member, and drops it if it writes the record back).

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
