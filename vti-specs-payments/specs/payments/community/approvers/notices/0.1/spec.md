---
slug: payments/community/approvers/notices
version: "0.1"
title: "Payments — Community — Notices for a payment approver"
summary: "A payment approver reads, signing as itself, what changed the payment approvers of the member it answers for."
status: draft
targetFrameworkVersion: "0.6.0"
category: payments
keywords: [payments, agent-payments, community, step-up]
parties:
  - role: Payment approver (a key on a device of the member's)
    requirement: REQUIRED
    member: issuer
  - role: Community (the Verifiable Trust Community whose Wallet holds the card)
    requirement: REQUIRED
    member: recipient
proofRequirement:
  request: REQUIRED
  response: RECOMMENDED
  rationale: >-
    The proof is the approver's only authority: the Community answers the key that signed, never a DID it names.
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
    The member's DID, and the DIDs, labels and times of approvers enrolled, waiting or removed. No card number, credential or token.
retention:
  class: durable
  rationale: >-
    The Community keeps notices for at least ninety days.
errorCodes: []
related:
  - payments/community/approvers/enrol/finish
  - payments/community/approvers/revoke
  - payments/community/approvers/list
---

## Abstract

The **Payments — Community — Notices for a payment approver** Trust Task. A payment approver reads, signing as itself, what changed the payment approvers of the member it answers for.

A **payment approver** (`payments/community/approvers/enrol/finish`) rests on the member's own DID. Whoever controls that DID — the member, or someone who has taken the Wallet that holds it — can enrol and remove approvers. This task is how the member's own devices learn of every such change without going through that DID: the approver signs with its own key, which the member's device holds, and the Community answers that key alone. A device that sees an enrolment or a removal its owner did not make tells them their DID is no longer theirs alone.

It is a member of the `payments/*` family, whose shared definitions are in [`common.schema.json`](../../../../_shared/0.1/common.schema.json) and whose conventions are in [`CONVENTIONS.md`](../../../../_shared/0.1/CONVENTIONS.md) (rule 10).

## Status of this Document

This specification is a **draft**. It targets framework version 0.6.0 and may change without a version bump while it remains a draft. It is published under an authority of its own, outside the official Trust Tasks registry.

## Conformance

The key words MUST, MUST NOT, REQUIRED, SHOULD, RECOMMENDED, MAY and OPTIONAL are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174) when, and only when, they appear in capitals.

## Authorization

The issuer MUST be a payment approver's own `did:key`, signing with that key: one live now, or removed in the last thirty days. Any other signer — the member's DID included — is refused with the framework's `permissionDenied`, the same for a key never bound and one removed too long ago.

## Request

The payload is the top-level schema in [`payload.schema.json`](payload.schema.json).

```json
{
  "id": "urn:uuid:3f6a8c1e-2b4d-4e7f-9a0c-5d1b3e7f9a2c",
  "type": "https://trust-tasks.affinidi.com/spec/payments/community/approvers/notices/0.1#request",
  "issuer": "did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH",
  "recipient": "did:web:community.example",
  "issuedAt": "2026-12-22T09:00:00Z",
  "payload": {
    "after": "ntc_4c1f0a9e2b7d4c3a8e5f1b0d9c2a7e4f"
  },
  "proof": {
    "type": "DataIntegrityProof",
    "cryptosuite": "eddsa-jcs-2022",
    "created": "2026-12-22T09:00:00Z",
    "verificationMethod": "did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH#z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH",
    "proofPurpose": "authentication",
    "proofValue": "z4Np9sR3tYcM8wB2hV7kQ1xL6dF5gJ0aWe2uT3oZnC8iK4pD7mH1yS9vE6bX5rA2jU8lG3fO7qN0tZ4zK1cW6mY3"
  }
}
```

## Response

The payload is the sub-schema reachable via `$anchor: "response"` in [`payload.schema.json`](payload.schema.json). Failures use `trust-task-error`, not a `#response` document.

```json
{
  "id": "urn:uuid:7b9d1f3a-5c2e-4a6b-8d0f-2e4a6c8b0d1f",
  "type": "https://trust-tasks.affinidi.com/spec/payments/community/approvers/notices/0.1#response",
  "issuer": "did:web:community.example",
  "recipient": "did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH",
  "issuedAt": "2026-12-22T09:00:01Z",
  "payload": {
    "member": "did:web:alice.example",
    "notices": [
      {
        "noticeId": "ntc_8e2a4c6b0d1f3a5c7e9b1d3f5a7c9e0b",
        "at": "2026-12-22T03:12:40Z",
        "kind": "enrolled",
        "approverDid": "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
        "label": "Laptop"
      }
    ]
  }
}
```

## Rules

1. The answer lists the notices of the member the issuer is, or was, bound to: each enrolment held for an approver's approval (`enrollmentHeld`), each enrolment (`enrolled`) and each removal (`removed`, with `removedBy`), oldest first, after `after`.
2. It lists nothing made before the issuer was enrolled, and, for a removed issuer, nothing made after its own removal, which it does list.
3. An `after` the Community no longer holds lists from the first notice the issuer may read, so a device that was away for long reads what remains.
4. A device that finds a notice its owner did not cause SHOULD tell them plainly that someone else controls their DID, and how to stop the cards they pay with.

## Errors

This task declares no codes of its own.

The framework's standard codes apply as well: `permissionDenied`, and `malformedRequest` for a payload that does not match the schema.

## Repeated requests

Reading changes nothing.

## Security & Privacy

### Data carried

The member's DID, and the DIDs, labels and times of approvers enrolled, waiting or removed. No card number, credential or token is carried.

### Why the approver signs

A notice told through the member's DID could be hidden by whoever controls that DID. The approver's key is on the member's own device, so this read reaches the member even when the DID does not.

### Retention

The Community keeps notices for at least ninety days, and answers a removed approver for thirty days after its removal.
