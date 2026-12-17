---
slug: payments/mandates/create
version: "0.1"
title: "Payments — Create Mandate"
summary: "An owner gives an agent a mandate to pay with one of their instruments: an open mandate is a budget for payments made with nobody present, and a closed mandate approves one payment the owner has seen."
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
    The Wallet keeps the mandate and the signed request that created it until the mandate lapses or is revoked,
    and an audit record after that.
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
    The Wallet keeps the mandate and the signed request that created it until the mandate lapses or is revoked,
    and an audit record after that.
errorCodes:
  - code: payments:instrumentNotFound
    meaning: >-
      No instrument has this identifier, or the caller may not see it. The two are not told apart.
    retryable: false
  - code: payments:notApprovable
    meaning: >-
      The payment is not waiting for approval, or the terms do not match what it is waiting for.
    retryable: false
related:
  - payments/mandates/list
  - payments/mandates/revoke
  - payments/pay
---

## Abstract

The **Payments — Create Mandate** Trust Task. An *Owner* gives an *Agent* permission to pay with an instrument. An **open** mandate is a budget: its own limits, which sellers, and until when; payments inside it are made without asking the owner again. A **closed** mandate approves exactly one payment, by its reference, seller and amount: it is how an owner approves a payment that is `awaitingApproval`. The request is signed by the owner, and the Wallet keeps it as the evidence of what the owner allowed.

It is a member of the `payments/*` family, whose shared definitions are in [`common.schema.json`](../../../_shared/0.1/common.schema.json) and whose conventions are in [`CONVENTIONS.md`](../../../_shared/0.1/CONVENTIONS.md).

## Status of this Document

This specification is a **draft**. It targets framework version 0.6.0 and may change without a version bump while it remains a draft. It is published under an authority of its own, outside the official Trust Tasks registry, while the family is specific to agent payments.

## Conformance

The key words MUST, MUST NOT, REQUIRED, SHOULD, RECOMMENDED, MAY and OPTIONAL are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174) when, and only when, they appear in capitals.

## Authorization

The issuer needs `PaymentPay` and MUST be the instrument's owner. The request `proof` is REQUIRED: the signed document is the mandate. A request that fails this is refused with the framework's `permissionDenied`.

## Request

The payload is the top-level schema in [`payload.schema.json`](payload.schema.json).

```json
{
  "id": "urn:uuid:0b2d4f6a-8c1e-4a3b-9d5f-7e6c5b4a3d21",
  "type": "https://trust-tasks.affinidi.com/spec/payments/mandates/create/0.1#request",
  "issuer": "did:web:owner.example",
  "recipient": "did:web:wallet.example",
  "issuedAt": "2026-12-16T12:00:00Z",
  "threadId": "urn:uuid:9e1a3c5b-7d2f-4b6e-8a0c-4f2d6b8e0a35",
  "payload": {
    "instrumentId": "ins_7f3k2m",
    "agent": "did:web:agent.example",
    "terms": {
      "kind": "open",
      "notAfter": "2027-01-16T09:00:00Z",
      "policy": {
        "lines": [
          {
            "currency": "USD",
            "perPayment": 2000,
            "day": {
              "amount": 3000,
              "count": 5
            },
            "week": {
              "amount": 30000,
              "count": 40
            },
            "month": {
              "amount": 80000,
              "count": 120
            }
          }
        ]
      },
      "sellers": {
        "kind": "anyVerified"
      }
    }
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
  "type": "https://trust-tasks.affinidi.com/spec/payments/mandates/create/0.1#response",
  "issuer": "did:web:wallet.example",
  "recipient": "did:web:owner.example",
  "issuedAt": "2026-12-16T12:00:01Z",
  "threadId": "urn:uuid:9e1a3c5b-7d2f-4b6e-8a0c-4f2d6b8e0a35",
  "payload": {
    "mandate": {
      "mandateId": "mnd_open_1",
      "instrumentId": "ins_7f3k2m",
      "owner": "did:web:owner.example",
      "agent": "did:web:agent.example",
      "issuedAt": "2026-12-16T09:00:00Z",
      "terms": {
        "kind": "open",
        "notAfter": "2027-01-16T09:00:00Z",
        "policy": {
          "lines": [
            {
              "currency": "USD",
              "perPayment": 2000,
              "day": {
                "amount": 3000,
                "count": 5
              },
              "week": {
                "amount": 30000,
                "count": 40
              },
              "month": {
                "amount": 80000,
                "count": 120
              }
            }
          ]
        },
        "sellers": {
          "kind": "anyVerified"
        }
      }
    }
  }
}
```

## Rules

1. An open mandate's limits narrow the instrument's limits and MUST NOT widen them: a payment under it is checked against both. The instrument's limits count every payment made with the instrument; the mandate's count only the payments made under that mandate, so one agent's spending never uses another's budget.
2. A closed mandate MUST cover only a payment with exactly its `reference`, `seller` and `amount`. If the seller's terms change after it is given, the payment goes back to the owner.
3. For a closed mandate, the Wallet MUST refuse with `payments:notApprovable` unless a payment with that reference is `awaitingApproval` on the instrument for the same seller and amount: an owner approves what the Wallet fetched from the seller, never an agent's description of it. It MUST also refuse with `payments:notApprovable` while the instrument is `frozen` or `suspended`: the owner lifts the stop first.
4. A mandate whose `notAfter` is not in the future MUST be refused as malformed.
5. What a closed mandate shows the seller, if anything, MUST be limited to that one payment. An open mandate MUST NOT be shown to a seller.

## Errors

| Code | Meaning | Retryable |
|---|---|---|
| `payments:instrumentNotFound` | No instrument has this identifier, or the caller may not see it. The two are not told apart. | no |
| `payments:notApprovable` | The payment is not waiting for approval, the terms do not match what it is waiting for, or the instrument is frozen or suspended. | no |

The framework's standard codes apply as well: `permissionDenied`, and `malformedRequest` for a payload that does not match the schema.

## Repeated requests

A repeated request with the same document `id` is answered with the first mandate. A new document is a new mandate.

## Security & Privacy

### Data carried

Payment metadata only. No card number, expiry date, security code, credential or token is carried in a request or a response, and a Wallet MUST refuse a request in which any text member carries what reads as a card number (`payments:cardDataRefused`). Text that comes from a seller (a name, a description) is the seller's own words and is untrusted: a consumer shows it as such and never acts on it.

### Correlation

An instrument's owner is one DID, whichever persona or agent pays with it: the provider and the seller may link payments made with the same card, and the owner is answerable for all of them. A payment `reference` is chosen by the payer and is sent to the seller as the idempotency key, so it SHOULD carry no personal data.

### Retention

The Wallet keeps the mandate and the signed request that created it until the mandate lapses or is revoked, and an audit record after that.
