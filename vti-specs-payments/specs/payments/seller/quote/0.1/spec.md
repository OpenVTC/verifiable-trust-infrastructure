---
slug: payments/seller/quote
version: "0.1"
title: "Payments — Seller: Quote"
summary: "A Wallet asks a Seller for the exact terms of one charge: the amount, who is paid and until when, as a quote the Wallet can pay."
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
  level: mutating
  rationale: >-
    The Seller records a quote the Wallet may pay once.
exposure:
  discloses: metadata
  actsAsSubject: false
  ingests: metadata
  rationale: >-
    A surface, a payment point, a charge request, the Wallet's reference for the payment, and the Seller's amount and payee. No credential.
retention:
  class: durable
  rationale: >-
    The Seller keeps the quote until it is paid or expires.
errorCodes:
  - code: payments:sellerSurfaceNotFound
    meaning: >-
      The Seller has no such surface, it is closed, or this Wallet may not pay it. The cases are not told apart.
    retryable: false
  - code: payments:sellerPointNotFound
    meaning: >-
      The surface has no such payment point, or it cannot take this charge.
    retryable: false
  - code: payments:sellerRequestRequired
    meaning: >-
      The surface's price is set per charge and the request named no `requestId`, or named one where the price is fixed.
    retryable: false
  - code: payments:sellerRequestNotOpen
    meaning: >-
      The charge request is unknown, already paid, cancelled or expired.
    retryable: false
related:
  - payments/seller/describe
  - payments/seller/pay
  - payments/seller/status
  - payments/pay
---

## Abstract

The **Payments — Seller: Quote** Trust Task. A *Wallet* asks a *Seller* for the terms of one charge at one payment point. The answer is what the Wallet checks against its owner's limits, holds budget for and, where the owner must approve, shows them. It is the Seller's signed statement of the amount and the payee, so the owner approves the Seller's words and never an agent's.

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
  "type": "https://trust-tasks.affinidi.com/spec/payments/seller/quote/0.1#request",
  "issuer": "did:webvh:QmWallet:wallet.example",
  "recipient": "did:webvh:QmSeller:pay.seller.example",
  "issuedAt": "2026-12-16T12:00:00Z",
  "threadId": "urn:uuid:9e1a3c5b-7d2f-4b6e-8a0c-4f2d6b8e0a35",
  "payload": {
    "surfaceId": "shop",
    "pointId": "mpp:stripe:stripe",
    "requestId": "preq_8f2k1m",
    "reference": "order-2026-12-16-0042"
  }
}
```

## Response

The payload is the sub-schema reachable via `$anchor: "response"` in [`payload.schema.json`](payload.schema.json). Failures use `trust-task-error`, not a `#response` document.

```json
{
  "id": "urn:uuid:5c7e9a1b-3d2f-4e6a-8b0c-1d3f5a7c9e2b",
  "type": "https://trust-tasks.affinidi.com/spec/payments/seller/quote/0.1#response",
  "issuer": "did:webvh:QmSeller:pay.seller.example",
  "recipient": "did:webvh:QmWallet:wallet.example",
  "issuedAt": "2026-12-16T12:00:01Z",
  "threadId": "urn:uuid:9e1a3c5b-7d2f-4b6e-8a0c-4f2d6b8e0a35",
  "payload": {
    "quoteId": "q_3h9s7d2k",
    "amount": {
      "amount": 1250,
      "currency": "USD"
    },
    "payee": "profile_1Example",
    "description": "Report for ACME",
    "expiresAt": "2026-12-16T12:05:00Z"
  }
}
```

## Rules

1. The Seller states `amount` in minor units of `currency` (CONVENTIONS §1), and `payee` as the point's processor names a seller when a credential is issued. For Stripe that is the Seller's profile id (`profile_…`, or `profile_test_…` in test mode: the `networkId` of an MPP challenge), never its account id (`acct_…`): a Shared Payment Token is limited to a seller's profile. The Wallet issues a credential limited to exactly that amount, that payee and no later than `expiresAt`.
2. On a surface priced per charge, `requestId` is REQUIRED and the quote is for that charge request's price; on a fixed-price surface it MUST be absent. Either mistake is refused `payments:sellerRequestRequired`.
3. A quote is bound to the Wallet it was given to. The Seller MUST refuse to take payment for it from any other identifier.
4. The same `reference` from the same Wallet, for the same surface, point and charge request, is answered with the same quote while it stands. The same `reference` with anything else changed is refused with the framework's `malformedRequest`.
5. `quoteId` is the Seller's own and opaque. The Wallet returns it unchanged in `payments/seller/pay` and reads nothing from it.
6. `description` is the Seller's own text, shown as such and never acted on.
7. A quote charges nothing and reserves nothing with a processor.

## Errors

| Code | Meaning | Retryable |
|---|---|---|
| `payments:sellerSurfaceNotFound` | The Seller has no such surface, it is closed, or this Wallet may not pay it. The cases are not told apart. | no |
| `payments:sellerPointNotFound` | The surface has no such payment point, or it cannot take this charge. | no |
| `payments:sellerRequestRequired` | The surface's price is set per charge and the request named no `requestId`, or named one where the price is fixed. | no |
| `payments:sellerRequestNotOpen` | The charge request is unknown, already paid, cancelled or expired. | no |

## Repeated requests

A repeat with the same `reference` and terms is answered with the same quote; see rule 4.

## Security & Privacy

### Data carried

A surface, a payment point, a charge request, the Wallet's reference for the payment, and the Seller's amount and payee. No credential.

### Correlation

The Seller learns the Wallet's identifier, which it sees on every payment that Wallet makes to it. It learns nothing of the owner, the agent, the instrument or the Wallet's limits.

### Retention

The Seller keeps the quote until it is paid or expires.
