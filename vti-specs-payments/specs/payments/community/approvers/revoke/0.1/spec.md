---
slug: payments/community/approvers/revoke
version: "0.1"
title: "Payments — Community — Remove a payment approver"
summary: "A member removes one of their own payment approvers."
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
  level: mutating
  rationale: >-
    The Community removes the binding and keeps it as a record that the DID is never bound again.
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
errorCodes:
  - code: payments:approverNotFound
    meaning: >-
      The issuer holds no live payment approver with this DID.
    retryable: false
related:
  - payments/community/approvers/list
  - payments/community/approvers/enrol/start
---

## Abstract

The **Payments — Community — Remove a payment approver** Trust Task. A member removes one of their own payment approvers.

A **payment approver** is a key on a device of the member's (their wallet app, or a browser plugin) that answers the member's own payment step-ups at this Community: when the member pays with a community card from a sign-in key, the payment waits until the approver signs for that one payment (`payments/community/pay`, rule 5). The member enrols and removes their own payment approvers; no administrator is involved.

A payment approver is **not** a step-up approver of the Verifiable Trust Infrastructure (`auth/step-up/approver/*`, VTI-APV-016): it is anchored on the member's own DID, not on evidence independent of it, so it answers **only** the member's own `payments/community/pay` step-ups. It never answers an administrative act, never counts as a factor the member already holds (so it cannot be used to enrol a step-up approver), and never stands in for an administrator's passkey. What it protects against is a stolen sign-in key, which cannot sign as the member's DID.

It is a member of the `payments/*` family, whose shared definitions are in [`common.schema.json`](../../../../_shared/0.1/common.schema.json) and whose conventions are in [`CONVENTIONS.md`](../../../../_shared/0.1/CONVENTIONS.md).

## Status of this Document

This specification is a **draft**. It targets framework version 0.6.0 and may change without a version bump while it remains a draft. It is published under an authority of its own, outside the official Trust Tasks registry.

## Conformance

The key words MUST, MUST NOT, REQUIRED, SHOULD, RECOMMENDED, MAY and OPTIONAL are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174) when, and only when, they appear in capitals.

## Authorization

The issuer MUST be a member of the Community, signing as the identifier it is a member under. A Community MAY also accept the request signed by a **sign-in key the member armed**, as the member's: removing an approver can only stop spending, never start it. A request that fails this is refused with the framework's `permissionDenied`.

## Request

The payload is the top-level schema in [`payload.schema.json`](payload.schema.json).

```json
{
  "id": "urn:uuid:0b2d4f6a-8c1e-4a3b-9d5f-7e6c5b4a3d21",
  "type": "https://trust-tasks.affinidi.com/spec/payments/community/approvers/revoke/0.1#request",
  "issuer": "did:web:alice.example",
  "recipient": "did:web:community.example",
  "issuedAt": "2026-12-18T12:00:00Z",
  "threadId": "urn:uuid:9e1a3c5b-7d2f-4b6e-8a0c-4f2d6b8e0a35",
  "payload": {
    "approverDid": "did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH"
  },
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
  "type": "https://trust-tasks.affinidi.com/spec/payments/community/approvers/revoke/0.1#response",
  "issuer": "did:web:community.example",
  "recipient": "did:web:alice.example",
  "issuedAt": "2026-12-18T12:00:01Z",
  "threadId": "urn:uuid:9e1a3c5b-7d2f-4b6e-8a0c-4f2d6b8e0a35",
  "payload": {
    "approver": {
      "approverDid": "did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH",
      "label": "Keyring \u2014 phone",
      "enrolledAt": "2026-12-18T12:01:00Z"
    }
  }
}
```

## Rules

1. The approver stops answering at once: a payment step-up it has not yet answered is no longer answerable by it.
2. The DID is never bound again, to anyone (enrol/finish rule 4).
3. Removing the last approver leaves the member unable to pay from a sign-in key until they enrol another; nothing else changes.
4. The Community records the removal, naming the member and the approver, and tells the member's approvers, the removed one included (`payments/community/approvers/notices`).
5. Removing the last approver starts 72 hours in which no new one can be enrolled (`enrol/start`, rule 4).

## Errors

| Code | Meaning | Retryable |
|---|---|---|
| `payments:approverNotFound` | The issuer holds no live payment approver with this DID. | no |

The framework's standard codes apply as well: `permissionDenied`, and `malformedRequest` for a payload that does not match the schema.

## Repeated requests

A repeat after success is `payments:approverNotFound`: the approver is already removed.

## Security & Privacy

### Data carried

An approver's DID, the member's label for it, and the times it was enrolled and last used. No card number, credential or token is carried.

### What an approver can do

Nothing but answer the member's own payment step-ups at this Community. It holds no standing, signs no operation and opens no session. A Community MUST keep payment approvers apart from step-up approvers in every check that counts a member's factors.

### Retention

The Community keeps a removed approver's record, so its DID is never bound again, and an audit record of every enrolment and removal.
