# vti-passkey

The WebAuthn passkey infrastructure the Verifiable Trust Agent and the
Verifiable Trust Community share: the `PasskeyState` trait each service
implements on its state, `build_webauthn` (relying party from the service's
public URL), `start_passkey_registration` with an authenticator name held to the
64 bytes CTAP2 guarantees, and the storage layer — enrolment tokens, passkey
users, credential mappings and in-flight ceremony state.

It was `vti-common`'s `passkey` feature. It is a crate of its own so that only
the services that run passkey ceremonies (`vta-service`, `vtc-service`) compile
`webauthn-rs`, which links OpenSSL: as a `vti-common` feature, a whole-workspace
build switched it on for every crate depending on `vti-common`, the CLIs
included. Nothing a CLI depends on may depend on this crate.

Part of the [Verifiable Trust Infrastructure](https://github.com/OpenVTC/verifiable-trust-infrastructure)
workspace. Apache-2.0.
