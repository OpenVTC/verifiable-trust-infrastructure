# Passkey attestation

When an authenticator registers a passkey it may send an **attestation
statement**: a signature by a key its manufacturer certified, saying what
make and model of authenticator made the credential. The VTA and the VTC
check that statement, verify its certificate chain against trusted roots,
and **record** what was established beside the passkey. Nothing is decided
from it: attestation is recorded, never required.

This page is for operators: what is recorded, how to configure it, and what
it costs. The verification rules are in `vti-webauthn`'s README and its `rp`
module documentation.

## What is recorded

Each passkey registered from this release on carries an attestation record:

| Field | Meaning |
|---|---|
| `trust` | `none` (no attestation sent), `selfAttested` (signed by the credential's own key), `verified` (the chain reaches a trusted root), `unverified` (valid, but provenance not established), `untrusted` (FIDO metadata reports the authenticator revoked or compromised) |
| `reason` | why `unverified` / `untrusted`: `noTrustAnchor`, `chainNotTrusted`, `metadataUnavailable`, `unsupportedAlgorithm`, `deprecatedFormat`, `statusCompromised`, `trustNotConfigured` |
| `format`, `type` | the statement format (`packed`, `tpm`, …) and attestation type (`basicOrAttCa`, `anonCa`, `self`, `none`) |
| `aaguid` | the authenticator model's AAGUID, when it sent one |
| `description` | the model's name, from FIDO metadata (or the configured root) — only when verified |
| `certificationStatus`, `latestStatus` | the FIDO certification status (`FIDO_CERTIFIED_L2`, …) and the latest status report, from FIDO metadata |
| `trustSource`, `mdsSerial` | which root verified it (`fidoMds` / `configured`) and the metadata BLOB's serial number |
| `certificateSha256`, `evaluatedAt` | the attestation certificate's fingerprint, and when this was evaluated |

Where it shows:

- **VTC** — `auth/passkey/list` (an administrator's own passkeys) and
  `auth/passkey/admin-list` (a member's step-up passkeys) carry it in
  `ext["org.openvtc.webauthn"].attestation`, keyed by credential id; the
  member portal's `GET /v1/member/passkeys` carries it as `attestation` on
  each passkey.
- **VTA** — `vta/passkey-vms/list` (and `GET
  /did/verification-methods/passkey`) carry it in
  `ext["org.openvtc.webauthn"].attestation`, keyed by verification-method
  id. It is **never** put in the DID document.

Passkeys registered before this release show no record.

## What is refused

A statement that is **cryptographically invalid or inconsistent** with the
registration — a bad signature, a certificate for another key, an AAGUID that
contradicts the authenticator data, a CA certificate as the attestation
certificate, a TPM or Android structure that does not match — fails the
registration, whatever is configured. A genuine authenticator never sends
one; a tampered or broken response does.

Everything else registers: no attestation, an unknown root, no metadata, a
revoked authenticator (recorded `untrusted` and logged with
`security_alert = true`), the deprecated `android-safetynet` format.

## Configuration

Both services read a `[webauthn.attestation]` section. Every key is optional.

```toml
[webauthn.attestation]
# VTC only — what each ceremony asks the authenticator for:
# "none", "indirect" or "direct".
admin = "direct"     # console passkeys, and the first administrator's at install
step_up = "direct"   # step-up (approval) passkeys
member = "none"      # member-portal passkeys

[webauthn.attestation.mds]
enabled = true                              # use the FIDO Metadata Service
url = "https://mds3.fidoalliance.org/"      # the BLOB's URL (https, public host)
refresh_hours = 24
timeout_secs = 120
max_bytes = 33554432                        # 32 MiB, the most accepted

# Further roots, for private or enterprise authenticators. Repeatable.
[[webauthn.attestation.trust_roots]]
pem_file = "/etc/vtc/attestation/acme-root.pem"   # or pem = """-----BEGIN CERTIFICATE-----…"""
description = "ACME corporate security key"
aaguids = ["0b4f3699-4016-4fa5-8e32-9948e0dce59c"] # optional: only these models
```

A configured root that cannot be read fails startup.

### Conveyance and what users see

`"direct"` asks the authenticator for its attestation as made. For a
**security key** (a roaming authenticator) the browser then asks the user
for consent — Chrome: *"… wants to see the make and model of your security
key"* — and anonymises the statement if they decline. **Platform passkeys**
(iCloud Keychain, Google Password Manager, Windows Hello synced passkeys)
almost always return no attestation whatever is asked, so they record
`none`. `"none"` asks for nothing and shows no prompt; set any ceremony back
to it to remove the prompt.

On the **VTA**, passkey verification methods are enrolled by the wallet,
which builds the creation options itself (`vta/passkey-vms/enroll-challenge`
carries no conveyance), so the wallet's own choice applies; there is no VTA
conveyance setting. The VTA verifies and records whatever statement the
wallet's authenticator sends.

### FIDO metadata

With `mds.enabled` (the default) the service fetches the FIDO Metadata
Service BLOB in the background — at startup and every `refresh_hours` — and
verifies its signature chain to the FIDO-published root built into the
binary (GlobalSign Root CA - R3, SHA-256
`cbb522d7b7f127ad6a0113865bdf1cd4102e7d0759af635a7cf4720dc963c53b`, valid to
2029-03-18). A BLOB is refused if its signature does not verify, it is past
its `nextUpdate`, or its serial number is lower than the one held.

- **One outbound HTTPS fetch** per refresh (about 11 MB today), through the
  workspace's hardened client: public addresses only, at most three
  redirects (the official URL redirects once), the timeout and size cap
  above. A failure is retried with a jittered backoff from one minute,
  doubling to at most six hours.
- **Cached** in the store (VTC: the `passkey` keyspace; VTA: `passkey_vms`;
  both excluded from backups), so a restart without network keeps verifying
  until the cached BLOB's `nextUpdate`.
- **Fails open.** If the BLOB cannot be fetched, registrations go on; once
  the held BLOB passes its `nextUpdate`, attestation is recorded
  `unverified` (`metadataUnavailable`) until a fetch succeeds. Failures are
  logged at `warn`.

Set `enabled = false` where the host has **no egress** — a VTA in a Nitro
Enclave, an air-gapped community — or to trust only `trust_roots`. Nothing
is fetched then, and only configured roots verify.

Certificate revocation lists are not checked, for the metadata chain or the
attestation chains: revocation of an authenticator model reaches the service
through the metadata's status reports.

## Using it later

The record is data a policy can read; nothing reads it today. A later rule
such as "administrators must use a FIDO-certified L2 key" is a check of
`trust == verified` and `certificationStatus` at enrolment.
