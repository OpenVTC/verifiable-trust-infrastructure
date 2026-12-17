---
slug: payments/credentials/revoke
version: "0.1"
title: "Payments — Revoke Credential"
summary: "An owner stops the credential of a payment whose outcome is not settled."
status: draft
targetFrameworkVersion: "0.6.0"
category: payments
keywords: [payments, agent-payments, wallet]
parties:
  - role: Owner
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
    The Wallet has the provider revoke the payment's credential where it is still usable, ends the payment as failed and returns its held budget.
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
    The Wallet keeps the payment's new state and an audit record of the request and its outcome.
errorCodes:
  - code: payments:instrumentNotFound
    meaning: >-
      No instrument has this identifier, or the caller may not see it. The two are not told apart.
    retryable: false
  - code: payments:paymentNotFound
    meaning: >-
      No payment has this reference on this instrument, or the caller may not see it.
    retryable: false
  - code: payments:noCredential
    meaning: >-
      The payment has not reached the point where a credential may exist. Withdraw it with `payments/cancel`.
    retryable: false
related:
  - payments/credentials/list
  - payments/cancel
  - payments/status
---

## Abstract

The **Payments — Revoke Credential** Trust Task. An *Owner* tells a *Wallet* to stop the credential of one payment on an instrument they own, so that a seller who has not yet charged it no longer can. It is for a payment that [`payments/cancel`](../../../cancel/0.1/spec.md) refuses because a credential may already exist: the seller has not answered, or is still reviewing. The provider that issued the credential decides which came first, the charge or the revocation, and the Wallet records what the provider says.

It is a member of the `payments/*` family, whose shared definitions are in [`common.schema.json`](../../../_shared/0.1/common.schema.json) and whose conventions are in [`CONVENTIONS.md`](../../../_shared/0.1/CONVENTIONS.md).

## Status of this Document

This specification is a **draft**. It targets framework version 0.6.0 and may change without a version bump while it remains a draft. It is published under an authority of its own, outside the official Trust Tasks registry, while the family is specific to agent payments.

## Conformance

The key words MUST, MUST NOT, REQUIRED, SHOULD, RECOMMENDED, MAY and OPTIONAL are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174) when, and only when, they appear in capitals.

## Authorization

The issuer needs `PaymentPay` and MUST be the instrument's owner. An agent cannot revoke; it withdraws its own payment with `payments/cancel` while that is still possible. A request that fails this is refused with the framework's `permissionDenied`.

## Request

The payload is the top-level schema in [`payload.schema.json`](payload.schema.json).

```json
{
  "id": "urn:uuid:0b2d4f6a-8c1e-4a3b-9d5f-7e6c5b4a3d21",
  "type": "https://trust-tasks.affinidi.com/spec/payments/credentials/revoke/0.1#request",
  "issuer": "did:web:owner.example",
  "recipient": "did:web:wallet.example",
  "issuedAt": "2026-12-16T12:00:00Z",
  "threadId": "urn:uuid:9e1a3c5b-7d2f-4b6e-8a0c-4f2d6b8e0a35",
  "payload": {
    "instrumentId": "ins_7f3k2m",
    "reference": "order-1"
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
  "type": "https://trust-tasks.affinidi.com/spec/payments/credentials/revoke/0.1#response",
  "issuer": "did:web:wallet.example",
  "recipient": "did:web:owner.example",
  "issuedAt": "2026-12-16T12:00:01Z",
  "threadId": "urn:uuid:9e1a3c5b-7d2f-4b6e-8a0c-4f2d6b8e0a35",
  "payload": {
    "payment": {
      "reference": "order-2026-12-16-001",
      "instrumentId": "ins_7f3k2m",
      "context": "home/shopping",
      "agent": "did:web:agent.example",
      "target": "https://seller.example/forecast",
      "state": "failed",
      "requestedAt": "2026-12-16T12:00:00Z",
      "updatedAt": "2026-12-16T12:00:03Z",
      "amount": {
        "amount": 1250,
        "currency": "USD"
      },
      "seller": {
        "id": "profile_61Sx",
        "displayName": "seller.example",
        "verified": true,
        "did": "did:web:seller.example"
      },
      "description": "One forecast",
      "mandateId": "mnd_open_1",
      "unattended": true
    },
    "settled": true
  }
}
```

## Rules

1. The task acts on a payment whose state is `submitted` or `unknown`. A payment that has not reached `submitted` has no credential and is refused with `payments:noCredential`. A payment whose outcome is already settled is answered as it stands, with `settled: true`.
2. The Wallet asks the rail where the credential stands and acts on the answer alone. A credential that is still usable is revoked, the payment becomes `failed` and its held budget is returned.
3. A credential the provider says was charged is not revoked: the payment was made. The Wallet records it as paid where the provider is the only witness, and otherwise waits for the seller's acknowledgement; the answer is `settled: false` until then.
4. Where the rail cannot be reached, or holds no credential yet for a payment the Wallet may still be sending, the payment becomes `unknown` and the answer is `settled: false`. The budget stays held. The owner asks again.
5. The Wallet never returns the budget while a credential might still be charged.
6. Revoking stops one payment. It does not stop the instrument, and it withdraws no mandate.
7. A revocation fails towards stopped. The Wallet MUST ask the rail even when it cannot write its audit record: it MUST NOT refuse or delay it for that, and MUST alert its operator that the record is missing. This holds only because revoking a credential can do nothing but reduce what may be spent.

## Errors

| Code | Meaning | Retryable |
|---|---|---|
| `payments:instrumentNotFound` | No instrument has this identifier, or the caller may not see it. The two are not told apart. | no |
| `payments:paymentNotFound` | No payment has this reference on this instrument, or the caller may not see it. | no |
| `payments:noCredential` | The payment has not reached the point where a credential may exist. Withdraw it with `payments/cancel`. | no |

The framework's standard codes apply as well: `permissionDenied`, and `malformedRequest` for a payload that does not match the schema.

## Repeated requests

The task is idempotent: revoking a credential that is already revoked, or a payment already settled, changes nothing.

## Security & Privacy

### Data carried

Payment metadata only. No card number, expiry date, security code, credential or token is carried in a request or a response, and a Wallet MUST refuse a request in which any text member carries what reads as a card number (`payments:cardDataRefused`). Text that comes from a seller (a name, a description) is the seller's own words and is untrusted: a consumer shows it as such and never acts on it.

### Correlation

An instrument's owner is one DID, whichever persona or agent pays with it: the provider and the seller may link payments made with the same card, and the owner is answerable for all of them. A payment `reference` is chosen by the payer and is sent to the seller as the idempotency key, so it SHOULD carry no personal data.

### Retention

The Wallet keeps the payment's new state and an audit record of the request and its outcome.
