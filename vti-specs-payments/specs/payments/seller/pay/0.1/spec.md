---
slug: payments/seller/pay
version: "0.1"
title: "Payments — Seller: Pay"
summary: "A Wallet pays a quote by sending the Seller a provider credential limited to exactly that charge, and learns whether it was charged."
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
    The Seller charges the credential through its processor and records the payment.
exposure:
  discloses: metadata
  actsAsSubject: false
  ingests: metadata
  rationale: >-
    The quote, the Wallet's reference and one provider credential limited to this charge. No card number, and nothing about the owner, the agent or the instrument.
retention:
  class: durable
  rationale: >-
    The Seller keeps its record of the payment. It MUST NOT keep the credential after the charge is decided.
errorCodes:
  - code: payments:sellerQuoteNotUsable
    meaning: >-
      The quote is unknown, expired, already paid or was given to another Wallet. Ask for a new one.
    retryable: false
  - code: payments:sellerOutcomeUnconfirmed
    meaning: >-
      An earlier payment against this quote or charge request has an outcome the Seller does not know. The Wallet MUST NOT pay it again; it asks `payments/seller/status`.
    retryable: false
  - code: payments:sellerCredentialRefused
    meaning: >-
      The credential is not of a kind the payment point takes, or carried what reads as a card number. Nothing was charged.
    retryable: false
related:
  - payments/seller/describe
  - payments/seller/quote
  - payments/seller/status
  - payments/pay
---

## Abstract

The **Payments — Seller: Pay** Trust Task. A *Wallet* pays a quote: it sends the *Seller* a credential its provider issued for exactly the quoted amount, payee and time, and the Seller answers whether it charged it. This is the one place a credential leaves the Wallet, and it goes to the Seller alone.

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
  "type": "https://trust-tasks.affinidi.com/spec/payments/seller/pay/0.1#request",
  "issuer": "did:webvh:QmWallet:wallet.example",
  "recipient": "did:webvh:QmSeller:pay.seller.example",
  "issuedAt": "2026-12-16T12:00:00Z",
  "threadId": "urn:uuid:9e1a3c5b-7d2f-4b6e-8a0c-4f2d6b8e0a35",
  "payload": {
    "quoteId": "q_3h9s7d2k",
    "reference": "order-2026-12-16-0042",
    "credential": {
      "kind": "sharedPaymentToken",
      "token": "spt_1ExampleTokenNotReal"
    }
  }
}
```

## Response

The payload is the sub-schema reachable via `$anchor: "response"` in [`payload.schema.json`](payload.schema.json). Failures use `trust-task-error`, not a `#response` document.

```json
{
  "id": "urn:uuid:5c7e9a1b-3d2f-4e6a-8b0c-1d3f5a7c9e2b",
  "type": "https://trust-tasks.affinidi.com/spec/payments/seller/pay/0.1#response",
  "issuer": "did:webvh:QmSeller:pay.seller.example",
  "recipient": "did:webvh:QmWallet:wallet.example",
  "issuedAt": "2026-12-16T12:00:01Z",
  "threadId": "urn:uuid:9e1a3c5b-7d2f-4b6e-8a0c-4f2d6b8e0a35",
  "payload": {
    "status": "paid",
    "receipt": {
      "id": "pi_3Example",
      "amount": {
        "amount": 1250,
        "currency": "USD"
      },
      "at": "2026-12-16T12:00:01Z"
    }
  }
}
```

## Rules

1. The Seller charges exactly the quote's amount to the credential, once, and answers `paid` with a `receipt` only when its processor confirmed the charge.
2. `declined` means the credential was not charged and will not be: the Wallet may release the budget it held. The charge request, if any, is open again and may be quoted again.
3. `held` means the Seller has taken the credential and not yet decided. The Wallet keeps its budget held and asks `payments/seller/status`; it MUST NOT send another credential for the same charge.
4. When the Seller cannot tell whether its processor charged the credential, it MUST refuse with `payments:sellerOutcomeUnconfirmed` and MUST NOT answer `declined`. The Wallet then asks its own provider whether the credential was used, and the Seller with `payments/seller/status`.
5. A request with no answer is not a decline. The Wallet treats the outcome as unknown and resolves it the same way.
6. The Seller MUST refuse a `quoteId` given to another Wallet, and a credential of a kind the payment point does not take.
7. The Seller MUST NOT log the credential, return it, or keep it after the charge is decided. A Wallet MUST NOT send this request on a transport that does not encrypt it end to end to the Seller.
8. `receipt.text` and `reason` are the Seller's own text, shown as such and never acted on.

## Errors

| Code | Meaning | Retryable |
|---|---|---|
| `payments:sellerQuoteNotUsable` | The quote is unknown, expired, already paid or was given to another Wallet. Ask for a new one. | no |
| `payments:sellerOutcomeUnconfirmed` | An earlier payment against this quote or charge request has an outcome the Seller does not know. The Wallet MUST NOT pay it again; it asks `payments/seller/status`. | no |
| `payments:sellerCredentialRefused` | The credential is not of a kind the payment point takes, or carried what reads as a card number. Nothing was charged. | no |

## Repeated requests

A repeat of the same request (the same `quoteId`, `reference` and credential) is answered with the outcome of the first: `paid` with the same receipt, or `held` with its current state. It never charges twice. A different credential for a quote already paid is refused `payments:sellerQuoteNotUsable`.

## Security & Privacy

### Data carried

The quote, the Wallet's reference and one provider credential limited to this charge. No card number, and nothing about the owner, the agent or the instrument.

### Correlation

The Seller learns the Wallet's identifier, which it sees on every payment that Wallet makes to it. It learns nothing of the owner, the agent, the instrument or the Wallet's limits.

### Retention

The Seller keeps its record of the payment. It MUST NOT keep the credential after the charge is decided.
