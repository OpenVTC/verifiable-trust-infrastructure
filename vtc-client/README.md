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
else is `VtcError::UnverifiedReply`, naming a `ReplyRefusal`. Error replies are
held to the same rule: any reply body that is JSON must be a verified document,
and only a non-JSON error body (a proxy's page) is passed on as
`VtcError::Http`. A community that answers unsigned, such as one not yet
provisioned, is refused over HTTPS. The signer's DID is resolved with the SDK's resolver; use
`VtcClient::with_reply_resolver` to supply another. Not yet checked: the role
the signing key holds (VTI-KEY-087/088), and replies that are not documents
(`member/sign-in/config`).

**HTTPS replies were not verified before this change**, so until a client has
this check, do not use VTC admission over HTTPS for a real community. The DIDComm
and TSP session transports were always verified.

Tests that fake a community sign its replies with `vtc_client::test_support`
(feature `test-support`).

## Status

First cut: authentication + member listing. Join / removal / policy methods are
layered on next.
