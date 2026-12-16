---
slug: payments/seller/describe
version: "0.1"
title: "Payments — Seller: Describe"
summary: "A Wallet asks a Seller what one of its surfaces is, what it charges and the ways it can be paid."
status: draft
targetFrameworkVersion: "0.6.0"
category: payments
keywords: [payments, agent-payments, wallet, seller]
parties:
  - role: Wallet (the Verifiable Trust Agent paying for its principal)
    requirement: REQUIRED
    member: issuer
  - role: Seller (the party paid, or the payment gateway acting for it)
    requirement: REQUIRED
    member: recipient
proofRequirement:
  request: REQUIRED
  response: REQUIRED
  rationale: >-
    The Seller's answer is what the Wallet shows its owner and holds budget against, and the Wallet's request is
    the Seller's evidence of who asked. Each proof says who said what whatever carried the document.
issuedAtRequirement:
  requirement: REQUIRED
  rationale: >-
    A re-delivered request must be placeable in the Seller's duplicate window and absorbed.
sideEffects:
  level: none
  rationale: >-
    The Seller answers from what it already holds. Nothing is opened, reserved or charged.
exposure:
  discloses: metadata
  actsAsSubject: false
  ingests: metadata
  rationale: >-
    A surface's identifier, name, price terms and payment points. Nothing about any buyer.
retention:
  class: transient
  rationale: >-
    The Seller need keep nothing beyond its ordinary request log.
errorCodes:
  - code: payments:sellerSurfaceNotFound
    meaning: >-
      The Seller has no such surface, it is closed, or this Wallet may not pay it. The cases are not told apart.
    retryable: false
related:
  - payments/seller/quote
  - payments/seller/pay
  - payments/seller/status
  - payments/pay
---

## Abstract

The **Payments — Seller: Describe** Trust Task. A *Wallet* asks a *Seller* to describe one surface: its name, its price or the terms a price is set under, and its payment points. Because the answer is a signed document from the Seller's own identifier, it is the Seller's statement of who is being paid; no separate signed manifest is needed.

It is one of the four `payments/seller/*` tasks a *Wallet* sends a *Seller*: [`describe`](../../describe/0.1/spec.md), [`quote`](../../quote/0.1/spec.md), [`pay`](../../pay/0.1/spec.md) and [`status`](../../status/0.1/spec.md). They are the Seller's side of [`payments/pay`](../../../pay/0.1/spec.md), which an agent asks of its Wallet; the agent never speaks to the Seller about payment and never holds a credential. Shared definitions are in [`common.schema.json`](../../../_shared/0.1/common.schema.json) and the family's conventions in [`CONVENTIONS.md`](../../../_shared/0.1/CONVENTIONS.md).

## Status of this Document

This specification is a **draft**. It targets framework version 0.6.0 and may change without a version bump while it remains a draft. It is published under an authority of its own, outside the official Trust Tasks registry, while the family is specific to agent payments.

## Conformance

The key words MUST, MUST NOT, REQUIRED, SHOULD, RECOMMENDED, MAY and OPTIONAL are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174) when, and only when, they appear in capitals.

## Authorization

There is no API key and no account. The Seller knows the Wallet by the identifier in `issuer`, proven by the request's proof and by the transport, and decides by that identifier whether to answer. A Seller that will not answer this Wallet refuses with `payments:sellerSurfaceNotFound` where the task declares it, and otherwise with the framework's `permissionDenied`.

The Wallet accepts an answer only from the identifier it addressed, proven the same way. That identifier is the Seller's identity as the Wallet shows it to its owner; nothing inside a payload changes it.

## Request

The payload is the top-level schema in [`payload.schema.json`](payload.schema.json).

```json
{
  "id": "urn:uuid:0b2d4f6a-8c1e-4a3b-9d5f-7e6c5b4a3d21",
  "type": "https://trust-tasks.affinidi.com/spec/payments/seller/describe/0.1#request",
  "issuer": "did:webvh:QmWallet:wallet.example",
  "recipient": "did:webvh:QmSeller:pay.seller.example",
  "issuedAt": "2026-12-16T12:00:00Z",
  "threadId": "urn:uuid:9e1a3c5b-7d2f-4b6e-8a0c-4f2d6b8e0a35",
  "payload": {
    "surfaceId": "shop"
  }
}
```

## Response

The payload is the sub-schema reachable via `$anchor: "response"` in [`payload.schema.json`](payload.schema.json). Failures use `trust-task-error`, not a `#response` document.

```json
{
  "id": "urn:uuid:5c7e9a1b-3d2f-4e6a-8b0c-1d3f5a7c9e2b",
  "type": "https://trust-tasks.affinidi.com/spec/payments/seller/describe/0.1#response",
  "issuer": "did:webvh:QmSeller:pay.seller.example",
  "recipient": "did:webvh:QmWallet:wallet.example",
  "issuedAt": "2026-12-16T12:00:01Z",
  "threadId": "urn:uuid:9e1a3c5b-7d2f-4b6e-8a0c-4f2d6b8e0a35",
  "payload": {
    "surfaceId": "shop",
    "name": "Weather reports",
    "price": {
      "kind": "perCharge",
      "currencies": [
        "USD"
      ],
      "least": {
        "amount": 50,
        "currency": "USD"
      },
      "most": {
        "amount": 10000,
        "currency": "USD"
      }
    },
    "paymentPoints": [
      {
        "pointId": "mpp:stripe:stripe",
        "label": "Card",
        "credentialKinds": [
          "sharedPaymentToken"
        ],
        "processor": "stripe"
      }
    ]
  }
}
```

## Rules

1. The Seller answers for the surface as it stands when the request arrives.
2. `name` and `description` are the Seller's own text. The Wallet shows them as the Seller's, bounded, and never acts on them.
3. A price of kind `perCharge` is set for each charge by a charge request the Seller opens and gives to the buyer's agent, which passes its identifier to the Wallet. The Wallet names it in `payments/seller/quote`.
4. The answer names no account, key or address of the Seller's processor. What is charged, and to whom, is stated in the quote.

## Errors

| Code | Meaning | Retryable |
|---|---|---|
| `payments:sellerSurfaceNotFound` | The Seller has no such surface, it is closed, or this Wallet may not pay it. The cases are not told apart. | no |

## Repeated requests

The task reads and changes nothing; it may be repeated.

## Security & Privacy

### Data carried

A surface's identifier, name, price terms and payment points. Nothing about any buyer.

### Correlation

The Seller learns the Wallet's identifier, which it sees on every payment that Wallet makes to it. It learns nothing of the owner, the agent, the instrument or the Wallet's limits.

### Retention

The Seller need keep nothing beyond its ordinary request log.
