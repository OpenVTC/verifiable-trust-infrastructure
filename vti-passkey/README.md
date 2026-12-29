# vti-passkey

The WebAuthn passkey infrastructure the Verifiable Trust Agent and the
Verifiable Trust Community share: the `PasskeyState` trait each service
implements on its state, `build_webauthn` (relying party from the service's
public URL), `start_passkey_registration` with an authenticator name held to the
64 bytes CTAP2 guarantees, and the storage layer — enrolment tokens, passkey
users, credential mappings and in-flight ceremony state, which only
`store::finish_registration` / `store::finish_authentication` finish: they take
it atomically, so a ceremony finishes at most once, on any number of
instances.

The relying party itself — ceremonies, the options sent to browsers, the stored
credential record — is `vti_webauthn::rp`, re-exported here as
[`webauthn`](https://docs.rs/vti-passkey/latest/vti_passkey/webauthn/). It is
aws-lc-rs throughout and links no OpenSSL; stored passkeys and the JSON
browsers exchange are unchanged from the `webauthn-rs` 0.5 code it replaced.

Part of the [Verifiable Trust Infrastructure](https://github.com/OpenVTC/verifiable-trust-infrastructure)
workspace. Apache-2.0.
