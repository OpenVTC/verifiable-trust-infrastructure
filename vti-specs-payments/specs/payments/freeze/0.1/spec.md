---
slug: payments/freeze
version: "0.1"
title: "Payments — Freeze"
summary: "A party that may use or administer a payment instrument stops it at once; only its owner can start it again."
status: draft
targetFrameworkVersion: "0.6.0"
category: payments
keywords: [payments, agent-payments, wallet]
parties:
  - role: Owner, Administrator or Agent
    requirement: REQUIRED
    member: issuer
  - role: Wallet (the Verifiable Trust Agent holding the instrument)
    requirement: REQUIRED
    member: recipient
proofRequirement:
  request: REQUIRED
  response: RECOMMENDED
  rationale: >-
    The task changes what may be paid, or pays. The signed request is the Wallet's evidence of who asked for
    what, in which words and when, independently of the transport. The response proof is RECOMMENDED so the
    issuer can show what the Wallet answered.
issuedAtRequirement:
  requirement: REQUIRED
  rationale: >-
    The task is consequential, so a re-delivered request must be placeable in the Wallet's duplicate window and
    absorbed.
sideEffects:
  level: mutating
  rationale: >-
    The Wallet stops the instrument and keeps an audit record of who froze it and why.
exposure:
  discloses: metadata
  actsAsSubject: true
  ingests: metadata
  rationale: >-
    Payment metadata only: labels, limits, references, sellers and amounts. No card number, credential or token
    is ever carried, in either direction. A card is identified by its brand and last four digits at most.
retention:
  class: durable
  rationale: >-
    The Wallet keeps the instrument's state and an audit record of the freeze: who asked, and why.
errorCodes:
  - code: payments:instrumentNotFound
    meaning: >-
      No instrument has this identifier, or the caller may not see it. The two are not told apart.
    retryable: false
  - code: payments:cardDataRefused
    meaning: >-
      A member carried what reads as a card number. The Wallet stores and forwards none, and the request was not acted on.
    retryable: false
related:
  - payments/unfreeze
  - payments/instruments/suspend
---

## Abstract

The **Payments — Freeze** Trust Task. A party that may use or administer an instrument tells a *Wallet* to stop it: nothing new is paid with it until its owner unfreezes it with [`payments/unfreeze`](../../unfreeze/0.1/spec.md). It is the stop button for someone who is not the owner: an administrator of the context the instrument is used in, or an agent that suspects it is being misused. A freeze can only stop spending; it gives its issuer nothing.

It is a member of the `payments/*` family, whose shared definitions are in [`common.schema.json`](../../_shared/0.1/common.schema.json) and whose conventions are in [`CONVENTIONS.md`](../../_shared/0.1/CONVENTIONS.md).

## Status of this Document

This specification is a **draft**. It targets framework version 0.6.0 and may change without a version bump while it remains a draft. It is published under an authority of its own, outside the official Trust Tasks registry, while the family is specific to agent payments.

## Conformance

The key words MUST, MUST NOT, REQUIRED, SHOULD, RECOMMENDED, MAY and OPTIONAL are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174) when, and only when, they appear in capitals.

## Authorization

The issuer MUST be able to see the instrument, in the context its scope names or in `context`, and hold `PaymentInstrumentManage` or `PaymentRequest`. The instrument's owner may freeze it too. A request that fails this is refused with the framework's `permissionDenied`.

## Request

The payload is the top-level schema in [`payload.schema.json`](payload.schema.json).

```json
{
  "id": "urn:uuid:0b2d4f6a-8c1e-4a3b-9d5f-7e6c5b4a3d21",
  "type": "https://trust-tasks.affinidi.com/spec/payments/freeze/0.1#request",
  "issuer": "did:web:owner.example",
  "recipient": "did:web:wallet.example",
  "issuedAt": "2026-12-16T12:00:00Z",
  "threadId": "urn:uuid:9e1a3c5b-7d2f-4b6e-8a0c-4f2d6b8e0a35",
  "payload": {
    "instrumentId": "ins_7f3k2m",
    "context": "home/shopping",
    "reason": "The agent was asked to pay a seller it does not know."
  },
  "proof": {
    "type": "DataIntegrityProof",
    "cryptosuite": "eddsa-jcs-2022",
    "created": "2026-12-16T12:00:00Z",
    "verificationMethod": "did:web:owner.example#key-1",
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
  "type": "https://trust-tasks.affinidi.com/spec/payments/freeze/0.1#response",
  "issuer": "did:web:wallet.example",
  "recipient": "did:web:owner.example",
  "issuedAt": "2026-12-16T12:00:01Z",
  "threadId": "urn:uuid:9e1a3c5b-7d2f-4b6e-8a0c-4f2d6b8e0a35",
  "payload": {
    "instrument": {
      "instrumentId": "ins_7f3k2m",
      "kind": "ownerCard",
      "owner": "did:web:owner.example",
      "label": "Everyday card",
      "brand": "visa",
      "lastFour": "4242",
      "scope": {
        "kind": "context",
        "path": "home/shopping"
      },
      "status": "frozen",
      "rails": [
        "org.openvtc.payments.simulated"
      ]
    },
    "credentialsRevoked": 1
  }
}
```

## Rules

1. An `active` instrument becomes `frozen`. From then on no payment is authorised with it and no credential is issued for it.
2. A `suspended` instrument stays `suspended` and the freeze is recorded beside the owner's suspension: when the owner resumes it, it becomes `frozen`, not `active`. The two stops are separate, and the owner lifts each one.
3. An instrument on which a freeze already stands is left as it is and answered as it stands; the first freeze's issuer, time and reason are kept.
4. The Wallet records who froze the instrument, when and the reason, and shows them to the owner as the instrument's `freeze` member.
5. A `pending` or `removed` instrument cannot be frozen; the request is refused with `permissionDenied`.
6. The Wallet then asks each rail to revoke every credential issued under the instrument whose payment is not settled. The rail decides: an unused credential is revoked, its payment ends unpaid and its hold is released; one the seller has already charged is not revoked and its payment runs its course. `credentialsRevoked` counts the payments ended this way. A freeze sent again while one stands changes nothing about the instrument and asks the rails again.
7. A payment whose budget is held and for which no credential has been issued ends unpaid and its hold is released the next time it is carried forward.
8. A freeze fails towards stopped. The Wallet MUST stop the instrument even when it cannot write its audit record or reach a rail: it MUST NOT refuse or delay the stop for either, MUST keep who froze the instrument, when and why with the instrument itself, and SHOULD raise an operator alert. This is the one task of the family that proceeds without its audit record, because refusing it leaves spending possible.
9. A payment waiting for its owner stays waiting: `payments/pay` answers `tryLater` with `wait: instrumentStopped`, the owner is not asked again, and an approval given while the instrument is stopped is refused. The owner unfreezes first.
10. Mandates, limits and history are kept.
11. The Wallet records who froze the instrument and the `reason`. `reason` is the issuer's own text: a consumer shows it as such and never acts on it.
12. Only the owner can undo a freeze. Nobody who froze an instrument can unfreeze it unless they own it.

## Errors

| Code | Meaning | Retryable |
|---|---|---|
| `payments:instrumentNotFound` | No instrument has this identifier, or the caller may not see it. The two are not told apart. | no |
| `payments:cardDataRefused` | A member carried what reads as a card number. The Wallet stores and forwards none, and the request was not acted on. | no |

The framework's standard codes apply as well: `permissionDenied`, and `malformedRequest` for a payload that does not match the schema.

## Repeated requests

The task is idempotent: freezing an instrument that is already stopped changes nothing.

## Security & Privacy

### Data carried

Payment metadata only. No card number, expiry date, security code, credential or token is carried in a request or a response, and a Wallet MUST refuse a request in which any text member carries what reads as a card number (`payments:cardDataRefused`). Text that comes from a seller (a name, a description) is the seller's own words and is untrusted: a consumer shows it as such and never acts on it.

### Correlation

An instrument's owner is one DID, whichever persona or agent pays with it: the provider and the seller may link payments made with the same card, and the owner is answerable for all of them. A payment `reference` is chosen by the payer and is sent to the seller as the idempotency key, so it SHOULD carry no personal data.

### Retention

The Wallet keeps the instrument's state and an audit record of the freeze: who asked, and why.
