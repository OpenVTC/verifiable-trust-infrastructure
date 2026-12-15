---
slug: payments/transactions/export
version: "0.1"
title: "Payments — Export Payments"
summary: "A holder of the export capability takes a copy of an instrument's payments, with their histories and receipts."
status: draft
targetFrameworkVersion: "0.6.0"
category: payments
keywords: [payments, agent-payments, wallet]
parties:
  - role: Owner or Auditor
    requirement: REQUIRED
    member: issuer
  - role: Wallet (the Verifiable Trust Agent holding the instrument)
    requirement: REQUIRED
    member: recipient
proofRequirement:
  request: REQUIRED
  response: RECOMMENDED
  rationale: >-
    The task takes payment records out of the Wallet. The signed request is the Wallet's evidence of who asked
    for which records and when, independently of the transport. The response proof is RECOMMENDED so the
    issuer can show what the Wallet answered.
issuedAtRequirement:
  requirement: REQUIRED
  rationale: >-
    The task is consequential, so a re-delivered request must be placeable in the Wallet's duplicate window and
    absorbed.
sideEffects:
  level: mutating
  rationale: >-
    The Wallet records the export in its audit trail. Nothing else at the Wallet changes.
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
    The Wallet keeps an audit record of each export: who asked, the instrument and the period. It does not keep the copy.
errorCodes:
  - code: payments:instrumentNotFound
    meaning: >-
      No instrument has this identifier, or the caller may not see it. The two are not told apart.
    retryable: false
related:
  - payments/transactions/list
  - payments/receipts/get
---

## Abstract

The **Payments — Export Payments** Trust Task. A caller takes a copy of the payments made with an instrument out of a *Wallet*: each payment, every state it entered, and its receipt. A copy that has left the Wallet is no longer governed by it, so the task has a capability of its own and every use is recorded.

It is a member of the `payments/*` family, whose shared definitions are in [`common.schema.json`](../../../_shared/0.1/common.schema.json) and whose conventions are in [`CONVENTIONS.md`](../../../_shared/0.1/CONVENTIONS.md).

## Status of this Document

This specification is a **draft**. It targets framework version 0.6.0 and may change without a version bump while it remains a draft. It is published under an authority of its own, outside the official Trust Tasks registry, while the family is specific to agent payments.

## Conformance

The key words MUST, MUST NOT, REQUIRED, SHOULD, RECOMMENDED, MAY and OPTIONAL are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174) when, and only when, they appear in capitals.

## Authorization

The issuer needs `PaymentHistoryExport` and MUST be the instrument's owner, or hold `PaymentHistoryRead` for an instrument it may see. A request that fails this is refused with the framework's `permissionDenied`.

## Request

The payload is the top-level schema in [`payload.schema.json`](payload.schema.json).

```json
{
  "id": "urn:uuid:0b2d4f6a-8c1e-4a3b-9d5f-7e6c5b4a3d21",
  "type": "https://trust-tasks.affinidi.com/spec/payments/transactions/export/0.1#request",
  "issuer": "did:web:owner.example",
  "recipient": "did:web:wallet.example",
  "issuedAt": "2026-12-16T12:00:00Z",
  "threadId": "urn:uuid:9e1a3c5b-7d2f-4b6e-8a0c-4f2d6b8e0a35",
  "payload": {
    "instrumentId": "ins_7f3k2m",
    "from": "2026-12-01T00:00:00Z",
    "to": "2027-01-01T00:00:00Z"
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
  "type": "https://trust-tasks.affinidi.com/spec/payments/transactions/export/0.1#response",
  "issuer": "did:web:wallet.example",
  "recipient": "did:web:owner.example",
  "issuedAt": "2026-12-16T12:00:01Z",
  "threadId": "urn:uuid:9e1a3c5b-7d2f-4b6e-8a0c-4f2d6b8e0a35",
  "payload": {
    "payments": [
      {
        "payment": {
          "reference": "order-2026-12-16-001",
          "instrumentId": "ins_7f3k2m",
          "context": "home/shopping",
          "agent": "did:web:agent.example",
          "target": "https://seller.example/forecast",
          "state": "captured",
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
          "unattended": true,
          "charge": "pi_3Qx",
          "receiptVerified": false
        },
        "history": [
          {
            "at": "2026-12-16T12:00:00Z",
            "state": "requested"
          },
          {
            "at": "2026-12-16T12:00:01Z",
            "state": "held"
          },
          {
            "at": "2026-12-16T12:00:03Z",
            "state": "captured"
          }
        ],
        "receipt": {
          "charge": "pi_3Qx",
          "verified": false,
          "document": "{\"id\":\"pi_3Qx\",\"status\":\"succeeded\"}"
        }
      }
    ]
  }
}
```

## Rules

1. The Wallet MUST record the export, with who asked and for which instrument and period, before it answers, and MUST NOT answer if it cannot.
2. `from` is inclusive and `to` exclusive; both are compared with the instant the payment was asked for. A request whose `to` is not after its `from` MUST be refused as malformed.
3. A `cursor` continues the list it was issued for. One presented with another period MUST be refused as malformed.
4. An export carries no credential, token or card number. A receipt's `document` is the seller's own text and is untrusted.

## Errors

| Code | Meaning | Retryable |
|---|---|---|
| `payments:instrumentNotFound` | No instrument has this identifier, or the caller may not see it. The two are not told apart. | no |

The framework's standard codes apply as well: `permissionDenied`, and `malformedRequest` for a payload that does not match the schema.

## Repeated requests

Each request is recorded. A repeated request returns the same payments while nothing has changed.

## Security & Privacy

### Data carried

Payment metadata only. No card number, expiry date, security code, credential or token is carried in a request or a response, and a Wallet MUST refuse a request in which any text member carries what reads as a card number (`payments:cardDataRefused`). Text that comes from a seller (a name, a description) is the seller's own words and is untrusted: a consumer shows it as such and never acts on it.

### Correlation

An instrument's owner is one DID, whichever persona or agent pays with it: the provider and the seller may link payments made with the same card, and the owner is answerable for all of them. A payment `reference` is chosen by the payer and is sent to the seller as the idempotency key, so it SHOULD carry no personal data.

### Retention

The Wallet keeps an audit record of each export: who asked, the instrument and the period. It does not keep the copy.
