---
slug: payments/community/approvers/enrol/finish
version: "0.1"
title: "Payments — Community — Finish enrolling a payment approver"
summary: "A member binds a payment approver of their own, with the approver's signed proof that it holds its key."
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
    The Community binds the approver to the member and keeps an audit record.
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
  - code: payments:enrollmentNotFound
    meaning: >-
      No enrolment with this identifier is open for the issuer, or it lapsed.
    retryable: false
  - code: payments:statementInvalid
    meaning: >-
      The approver's statement is not a valid enrolment statement for this enrolment.
    retryable: false
  - code: payments:approverNotDistinct
    meaning: >-
      The approver is the member's DID, a key in the member's DID document, a key that signs operations here, or a party with standing of its own.
    retryable: false
  - code: payments:approverAlreadyBound
    meaning: >-
      The approver is bound already, here, to anyone, or was bound and removed.
    retryable: false
  - code: payments:tooManyApprovers
    meaning: >-
      The member already holds five payment approvers. Remove one first.
    retryable: false
  - code: payments:enrollmentCoolingOff
    meaning: >-
      The member's last payment approver was removed less than 72 hours ago. A new one can be enrolled after `details.retryAfter`.
    retryable: true
related:
  - payments/community/approvers/notices
  - payments/community/approvers/enrol/start
  - payments/community/approvers/list
  - payments/community/approvers/revoke
  - auth/step-up/approver/attest
---

## Abstract

The **Payments — Community — Finish enrolling a payment approver** Trust Task. A member binds a payment approver of their own, with the approver's signed proof that it holds its key.

A **payment approver** is a key on a device of the member's (their wallet app, or a browser plugin) that answers the member's own payment step-ups at this Community: when the member pays with a community card from a sign-in key, the payment waits until the approver signs for that one payment (`payments/community/pay`, rule 5). The member enrols and removes their own payment approvers; no administrator is involved.

A payment approver is **not** a step-up approver of the Verifiable Trust Infrastructure (`auth/step-up/approver/*`, VTI-APV-016): it is anchored on the member's own DID, not on evidence independent of it, so it answers **only** the member's own `payments/community/pay` step-ups. It never answers an administrative act, never counts as a factor the member already holds (so it cannot be used to enrol a step-up approver), and never stands in for an administrator's passkey. What it protects against is a stolen sign-in key, which cannot sign as the member's DID.

It is a member of the `payments/*` family, whose shared definitions are in [`common.schema.json`](../../../../../_shared/0.1/common.schema.json) and whose conventions are in [`CONVENTIONS.md`](../../../../../_shared/0.1/CONVENTIONS.md).

## Status of this Document

This specification is a **draft**. It targets framework version 0.6.0 and may change without a version bump while it remains a draft. It is published under an authority of its own, outside the official Trust Tasks registry.

## Conformance

The key words MUST, MUST NOT, REQUIRED, SHOULD, RECOMMENDED, MAY and OPTIONAL are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174) when, and only when, they appear in capitals.

## Authorization

The issuer MUST be a member of the Community, signing as the identifier it is a member under, **with a key of that identifier's own DID document**. A Community MUST NOT accept the request from a sign-in key the member armed or any other delegated key: such a key is exactly what a payment approver guards against. A request that fails this is refused with the framework's `permissionDenied`.

## Request

The payload is the top-level schema in [`payload.schema.json`](payload.schema.json).

```json
{
  "id": "urn:uuid:0b2d4f6a-8c1e-4a3b-9d5f-7e6c5b4a3d21",
  "type": "https://trust-tasks.affinidi.com/spec/payments/community/approvers/enrol/finish/0.1#request",
  "issuer": "did:web:alice.example",
  "recipient": "did:web:community.example",
  "issuedAt": "2026-12-18T12:00:00Z",
  "threadId": "urn:uuid:9e1a3c5b-7d2f-4b6e-8a0c-4f2d6b8e0a35",
  "payload": {
    "enrollmentId": "enr_6c1f0a9e2b7d4c3a8e5f1b0d9c2a7e4f",
    "approverDid": "did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH",
    "label": "Keyring \u2014 phone",
    "statement": {
      "type": "https://trusttasks.org/spec/auth/step-up/approver/attest/0.2#request",
      "issuer": "did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH",
      "payload": {
        "purpose": "enrol",
        "subject": "did:web:alice.example",
        "audience": "did:web:community.example",
        "challenge": "q0w9e8r7t6y5u4i3o2p1a0s9d8f7g6h5j4k3l2z1x0c",
        "boundTo": "enr_6c1f0a9e2b7d4c3a8e5f1b0d9c2a7e4f"
      },
      "proof": {
        "type": "DataIntegrityProof",
        "cryptosuite": "eddsa-jcs-2022"
      }
    }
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
  "type": "https://trust-tasks.affinidi.com/spec/payments/community/approvers/enrol/finish/0.1#response",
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

1. The issuer is the member who started the enrolment, signing with a key of their own DID (Authorization). Another signer is refused `payments:enrollmentNotFound`, and the enrolment stays open.
2. `statement` is the approver's complete, signed `auth/step-up/approver/attest/0.2` document with `purpose: enrol`, issued by `approverDid`, `subject` the member, `audience` the Community, `challenge` the start's and `boundTo` the `enrollmentId`, issued within the enrolment's lifetime. It is verified as received and spent once. Anything else is `payments:statementInvalid`.
3. The approver is distinct from the member's DID, from every verification method of the member's DID document, from every key that signs operations at the Community, and holds no standing of its own (`payments:approverNotDistinct`). The Community checks this again every time the approver answers.
4. An approver DID is bound once, to one member, ever: one bound already, or bound and removed, is refused `payments:approverAlreadyBound`.
5. The binding, the cap and the enrolment's use are one step: two finishes cannot both pass the cap or bind one approver twice.
6. The bound approver answers the member's own `payments/community/pay` step-ups and nothing else (Abstract). The Community records the enrolment, naming the member and the approver, and MAY tell its administrators that a member enrolled one.
7. **An existing approver approves a new one.** A member who holds a live payment approver when the finish arrives enrols another only with one of them approving it. After rules 1–3 pass, the Community refuses with `permissionDenied` carrying `details.stepUpRequest` (an `auth/step-up/approve-request` bound to this request's digest, offering only the member's live payment approvers, whose device shows the new approver's DID and label) and `details.stepUpHandoff`, keeps the enrolment open for up to fifteen minutes more, and tells the member's approvers (rule 9, `enrollmentHeld`). The answer is signed by the member's own identifier with the evidence of one of those approvers. The same request sent again after the answer spends the step-up once and binds the approver; the statement is not checked for freshness a second time, but it MUST be the statement first checked. A member holding no live payment approver enrols their first without this step, except while `enrol/start` rule 4 (72 hours after the last was removed) refuses it with `payments:enrollmentCoolingOff`.
8. **The member's keys are recorded.** The Community records, with the binding, the keys of the member's DID document as the finish found them. When the keys of that document are found to differ, whenever the Community reads them for the member's approvers (an answer, a list, an enrolment, a step-up offered), it removes every payment approver of the member, as if the member had removed each (`removedBy: keysChanged`). A member whose identifier itself changes holds none of the old identifier's approvers.
9. **Every change is told to the member's approvers.** Each enrolment held, each enrolment and each removal is kept as a notice for the member's payment approvers, live ones and ones removed in the last thirty days, which read it signing as themselves (`payments/community/approvers/notices`). The Community keeps notices for at least ninety days.

## Errors

| Code | Meaning | Retryable |
|---|---|---|
| `payments:enrollmentNotFound` | No enrolment with this identifier is open for the issuer, or it lapsed. | no |
| `payments:statementInvalid` | The approver's statement is not a valid enrolment statement for this enrolment. | no |
| `payments:approverNotDistinct` | The approver is the member's DID, a key in the member's DID document, a key that signs operations here, or a party with standing of its own. | no |
| `payments:approverAlreadyBound` | The approver is bound already, here, to anyone, or was bound and removed. | no |
| `payments:tooManyApprovers` | The member already holds five payment approvers. Remove one first. | no |
| `payments:enrollmentCoolingOff` | The member's last payment approver was removed less than 72 hours ago. A new one can be enrolled after `details.retryAfter`. | yes |

The framework's standard codes apply as well: `permissionDenied`, and `malformedRequest` for a payload that does not match the schema.

## Repeated requests

The enrolment is single use: a repeat after success is `payments:enrollmentNotFound`, and the approver is listed by `payments/community/approvers/list`. A request held for an existing approver's approval (rule 7) is sent again unchanged to carry it on.

## Security & Privacy

### Data carried

An approver's DID, the member's label for it, and the times it was enrolled and last used. No card number, credential or token is carried.

### What an approver can do

Nothing but answer the member's own payment step-ups at this Community. It holds no standing, signs no operation and opens no session. A Community MUST keep payment approvers apart from step-up approvers in every check that counts a member's factors.

### Retention

The Community keeps a removed approver's record, so its DID is never bound again, and an audit record of every enrolment and removal.
