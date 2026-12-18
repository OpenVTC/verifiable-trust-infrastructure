---
slug: payments/community/approvers/list
version: "0.1"
title: "Payments — Community — My payment approvers"
summary: "A member lists their own payment approvers."
status: draft
targetFrameworkVersion: "0.6.0"
category: payments
keywords: [payments, agent-payments, community, step-up]
parties:
  - role: Member
    requirement: REQUIRED
    member: issuer
  - role: Community (the Verifiable Trust Community whose Wallet holds the card)
    requirement: REQUIRED
    member: recipient
proofRequirement:
  request: REQUIRED
  response: RECOMMENDED
  rationale: >-
    The signed request is the Community's evidence of who asked for what, independently of the transport.
issuedAtRequirement:
  requirement: REQUIRED
  rationale: >-
    A re-delivered request must be placeable in the Community's duplicate window and absorbed.
sideEffects:
  level: none
  rationale: >-
    Reads only.
exposure:
  discloses: metadata
  actsAsSubject: false
  ingests: metadata
  rationale: >-
    An approver's DID and label, and the times it was enrolled and used. No card number, credential or token.
retention:
  class: durable
  rationale: >-
    The Community keeps every approver it bound, a removed one as a record that its DID is never bound again.
errorCodes: []
related:
  - payments/community/approvers/enrol/start
  - payments/community/approvers/revoke
---

## Abstract

The **Payments — Community — My payment approvers** Trust Task. A member lists their own payment approvers.

A **payment approver** is a key on a device of the member's (their wallet app, or a browser plugin) that answers the member's own payment step-ups at this Community: when the member pays with a community card from a sign-in key, the payment waits until the approver signs for that one payment (`payments/community/pay`, rule 5). The member enrols and removes their own payment approvers; no administrator is involved.

A payment approver is **not** a step-up approver of the Verifiable Trust Infrastructure (`auth/step-up/approver/*`, VTI-APV-016): it is anchored on the member's own DID, not on evidence independent of it, so it answers **only** the member's own `payments/community/pay` step-ups. It never answers an administrative act, never counts as a factor the member already holds (so it cannot be used to enrol a step-up approver), and never stands in for an administrator's passkey. What it protects against is a stolen sign-in key, which cannot sign as the member's DID.

It is a member of the `payments/*` family, whose shared definitions are in [`common.schema.json`](../../../../_shared/0.1/common.schema.json) and whose conventions are in [`CONVENTIONS.md`](../../../../_shared/0.1/CONVENTIONS.md).

## Status of this Document

This specification is a **draft**. It targets framework version 0.6.0 and may change without a version bump while it remains a draft. It is published under an authority of its own, outside the official Trust Tasks registry.

## Conformance

The key words MUST, MUST NOT, REQUIRED, SHOULD, RECOMMENDED, MAY and OPTIONAL are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174) when, and only when, they appear in capitals.

## Authorization

The issuer MUST be a member of the Community, signing as the identifier it is a member under. A Community MAY also accept the request signed by a **sign-in key the member armed**, as the member's: it is a read of the member's own. A request that fails this is refused with the framework's `permissionDenied`.

## Request

The payload is the top-level schema in [`payload.schema.json`](payload.schema.json).

```json
{
  "id": "urn:uuid:0b2d4f6a-8c1e-4a3b-9d5f-7e6c5b4a3d21",
  "type": "https://trust-tasks.affinidi.com/spec/payments/community/approvers/list/0.1#request",
  "issuer": "did:web:alice.example",
  "recipient": "did:web:community.example",
  "issuedAt": "2026-12-18T12:00:00Z",
  "threadId": "urn:uuid:9e1a3c5b-7d2f-4b6e-8a0c-4f2d6b8e0a35",
  "payload": {},
  "proof": {
    "type": "DataIntegrityProof",
    "cryptosuite": "eddsa-jcs-2022",
    "created": "2026-12-18T12:00:00Z",
    "verificationMethod": "did:web:alice.example#key-1",
    "proofPurpose": "authentication",
    "proofValue": "z4Np9sR3tYcM8wB2hV7kQ1xL6dF5gJ0aWe2uT3oZnC8iK4pD7mH1yS9vE6bX5rA2jU8lG3fO7qN0tZ4zK1cW6mY3"
  }
}
```

## Response

The payload is the sub-schema reachable via `$anchor: "response"` in [`payload.schema.json`](payload.schema.json). Failures use `trust-task-error`, not a `#response` document.

```json
{
  "id": "urn:uuid:5c7e9a1b-3d2f-4e6a-8b0c-1d3f5a7c9e2b",
  "type": "https://trust-tasks.affinidi.com/spec/payments/community/approvers/list/0.1#response",
  "issuer": "did:web:community.example",
  "recipient": "did:web:alice.example",
  "issuedAt": "2026-12-18T12:00:01Z",
  "threadId": "urn:uuid:9e1a3c5b-7d2f-4b6e-8a0c-4f2d6b8e0a35",
  "payload": {
    "approvers": [
      {
        "approverDid": "did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH",
        "label": "Keyring \u2014 phone",
        "enrolledAt": "2026-12-18T12:01:00Z",
        "lastUsedAt": "2026-12-18T14:30:00Z"
      }
    ]
  }
}
```

## Rules

1. The answer lists the issuer's live payment approvers, newest first, and nothing of anyone else's.
2. It never lists a step-up approver: those are `auth/step-up/approver/list`'s.

## Errors

This task declares no codes of its own.

The framework's standard codes apply as well: `permissionDenied`, and `malformedRequest` for a payload that does not match the schema.

## Repeated requests

Reading changes nothing.

## Security & Privacy

### Data carried

An approver's DID, the member's label for it, and the times it was enrolled and last used. No card number, credential or token is carried.

### What an approver can do

Nothing but answer the member's own payment step-ups at this Community. It holds no standing, signs no operation and opens no session. A Community MUST keep payment approvers apart from step-up approvers in every check that counts a member's factors.

### Retention

The Community keeps a removed approver's record, so its DID is never bound again, and an audit record of every enrolment and removal.
