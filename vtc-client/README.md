# vtc-client

Client SDK for a Verifiable Trust Community (VTC) — the VTC counterpart to
[`vta-sdk`](../vta-sdk) (which is the client for VTAs).

Authenticate to a VTC and drive its member-facing / admin-facing surface over
REST: list members (the community roster), run the join ceremony, remove
members, and manage community policy.

It's deliberately thin: authentication reuses `vta-sdk`'s audience-agnostic
challenge-response flow (`auth_light::challenge_response_light`), and the join
wire types are re-exported from `vta_sdk::protocols::join_requests`. Only the
VTC-specific REST shapes (member records, pagination) live here.

Pass the **full** API base including the mount (default `/v1`), e.g.
`https://vtc.example.com/v1`.

## HTTPS replies are verified

Every reply to a signed document posted over HTTPS must carry a proof that
verifies, made with the `authentication` key of the community DID the client was
built with, answering the document it sent (`threadId` equals the request `id`).
Proofs under `eddsa-jcs-2022`, `mldsa44-jcs-2024`, `mldsa65-jcs-2024` and
`mldsa87-jcs-2024` are accepted (alone, or as a set in which every member
verifies; which a signer must carry for its posture is the SDK's rule); anything
else is `VtcError::UnverifiedReply`, naming a `ReplyRefusal`. An error reply that
carries a proof is held to the same rule. An error reply with no proof (a proxy's
page, the VTC's own rate limiter) is `VtcError::HttpStatus`: only its status is
believed, and its body is kept for display and never read as a refusal. A
community that answers unsigned, such as one not yet provisioned, therefore
cannot complete an operation over HTTPS. The signer's DID is resolved with the
SDK's resolver; use `VtcClient::with_reply_resolver` to supply another. When the
community's DID
document separates its keys by role (key level 2 or 3), the proof must also be
made by a key bound to `operational` (VTI-KEY-087/088): an `attestation` key, or
a key of no role, is refused as `ReplyRefusal::NotOperational` even if the
document lists it under `authentication`. A level-1 community is judged by the
relationship alone. Not checked: replies that are not documents
(`member/sign-in/config`).

**HTTPS replies were not verified before this change**, so until a client has
this check, do not use VTC admission over HTTPS for a real community. The DIDComm
and TSP session transports were always verified.

## Which key signs

A `did:key` identity signs with itself. Over HTTPS, a secrets bundle signs with
the key its own DID document names
(`DidSecretsBundle::trust_task_signing_key_for`): the first key listed under
`authentication` or, at key level 2 or 3, bound to `operational` (VTI-KEY-087)
that the bundle holds as an Ed25519 key. A listed key it does not hold is passed
over, so a bundle works while a rotation lists the old key and the new. The document's
order decides, never a key's name (`#key-0`) or its place in the bundle.
`SessionIdentity::holder_key` resolves the DID to read that; `holder_key_in`
takes the document from the caller. A bundle that holds none of those keys is
`VtcError::Signing`: the client refuses rather than sign with a key the document
does not list for it. The persona's DID must therefore be resolvable by the
process.

The TSP and DIDComm session transports do not follow this rule yet: they sign
with the bundle's first Ed25519 key, without reading the document. A bundle that
does not lead with the key above (for example one listing an ID-token key first)
works over HTTPS and is refused over a session.

Tests that fake a community sign its replies with `vtc_client::test_support`
(feature `test-support`).

## Status

First cut: authentication + member listing. Join / removal / policy methods are
layered on next.
