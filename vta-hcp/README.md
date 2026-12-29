# vta-hcp

The Verifiable Trust Agent's Human Context Protocol (HCP) provider: the VTA as
HCP Provider and Authorization Service, holding the person's grants, token
hashes, revocation tombstones, held grant requests, entries, directives and
notices.

A subsystem crate behind `vta-service`'s `hcp` cargo feature, off by default.
Its wire types come from `vti-specs-hcp`. It does not depend on `vta-service`.
The design is `docs/05-design-notes/hcp.md` in the workspace.

Task A2 of the HCP V0 checklist lays down the contract the other tasks build
on: the `HcpProvider` trait, `HcpCtx`, `HcpError` and its mapping to the wire
codes, the per-request check and its `VerifiedGrant`, hashed opaque tokens,
the stores, the `hcp.*` audit event vocabulary, and a fixture `StubHcp`.
Tasks A3–A6 implement the provider over it (`VtaHcp`): the held grant request,
entries and the lexical query, revocation and its notice, and the audit log
and disclosure summary.

Part of the [Verifiable Trust Infrastructure](https://github.com/OpenVTC/verifiable-trust-infrastructure)
workspace. Apache-2.0.
