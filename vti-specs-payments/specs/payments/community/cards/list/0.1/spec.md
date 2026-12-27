---
slug: payments/community/cards/list
version: "0.1"
title: "Payments — Community — List cards"
summary: "A governor lists the community cards they govern."
status: draft
targetFrameworkVersion: "0.6.0"
category: payments
keywords: [payments, agent-payments, community]
parties:
  - role: Governor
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
  level: none
  rationale: >-
    Reads only. The Community changes nothing, though it may ask its Wallet where things stand.
exposure:
  discloses: metadata
  actsAsSubject: false
  ingests: metadata
  rationale: >-
    Payment metadata only: labels, limits, references, sellers and amounts. No card number, credential or token
    is ever carried, in either direction. A card is identified by its brand and last four digits at most.
retention:
  class: durable
  rationale: >-
    The Community keeps its cards' records, which member and group each payment was made for, and audit records.
errorCodes:
  - code: payments:walletUnavailable
    meaning: >-
      The Community's Wallet did not answer. Nothing was recorded; the same request may be sent again.
    retryable: true
related:
  - payments/community/mine
  - payments/community/cards/authorize
---

## Abstract

The **Payments — Community — List cards** Trust Task. A governor lists the community cards they govern. A community card is held at the Community's own Wallet (its Verifiable Trust Agent) with the Community as its single owner; the Community's administrators decide for it, and its groups spend from it, each under a mandate of its own. See *Community cards in a VTC* in the design note.

It is a member of the `payments/*` family, whose shared definitions are in [`common.schema.json`](../../../../_shared/0.1/common.schema.json) and whose conventions are in [`CONVENTIONS.md`](../../../../_shared/0.1/CONVENTIONS.md).

## Status of this Document

This specification is a **draft**. It targets framework version 0.6.0 and may change without a version bump while it remains a draft. It is published under an authority of its own, outside the official Trust Tasks registry.

## Conformance

The key words MUST, MUST NOT, REQUIRED, SHOULD, RECOMMENDED, MAY and OPTIONAL are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174) when, and only when, they appear in capitals.

## Authorization

The issuer MUST be an administrator of the Community holding `vtc.payments.manage` for at least one card. The answer lists only the cards the issuer governs.

## Request

The payload is the top-level schema in [`payload.schema.json`](payload.schema.json).

```json
{
  "id": "urn:uuid:0b2d4f6a-8c1e-4a3b-9d5f-7e6c5b4a3d21",
  "type": "https://trust-tasks.affinidi.com/spec/payments/community/cards/list/0.1#request",
  "issuer": "did:web:parent.example",
  "recipient": "did:web:community.example",
  "issuedAt": "2026-12-17T12:00:00Z",
  "threadId": "urn:uuid:9e1a3c5b-7d2f-4b6e-8a0c-4f2d6b8e0a35",
  "payload": {},
  "proof": {
    "type": "DataIntegrityProof",
    "cryptosuite": "eddsa-jcs-2022",
    "created": "2026-12-17T12:00:00Z",
    "verificationMethod": "did:web:parent.example#key-1",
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
  "type": "https://trust-tasks.affinidi.com/spec/payments/community/cards/list/0.1#response",
  "issuer": "did:web:community.example",
  "recipient": "did:web:parent.example",
  "issuedAt": "2026-12-17T12:00:01Z",
  "threadId": "urn:uuid:9e1a3c5b-7d2f-4b6e-8a0c-4f2d6b8e0a35",
  "payload": {
    "cards": [
      {
        "cardId": "ins_7f3k2m",
        "label": "Family card",
        "brand": "visa",
        "lastFour": "4242",
        "status": "active",
        "policy": {
          "lines": [
            {
              "currency": "USD",
              "perPayment": 5000,
              "day": {
                "amount": 10000,
                "count": 10
              },
              "week": {
                "amount": 40000,
                "count": 40
              },
              "month": {
                "amount": 100000,
                "count": 120
              }
            }
          ]
        },
        "groups": [
          {
            "groupId": "grp_kids0000000000000",
            "mandateId": "mnd_open_1",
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
                    "amount": 10000,
                    "count": 20
                  },
                  "month": {
                    "amount": 20000,
                    "count": 60
                  }
                }
              ]
            },
            "sellers": {
              "kind": "anyVerified"
            },
            "notAfter": "2027-06-30T00:00:00Z",
            "openedAt": "2026-12-17T12:00:00Z"
          }
        ],
        "enrolledBy": "did:web:parent.example"
      }
    ]
  }
}
```

## Rules

1. The answer lists every card, including `removed` ones, that the issuer governs, each as the Wallet answers its status now; a card the Wallet cannot be asked about is listed as the Community last recorded it.
2. A `pending` card that is finished by an account link carries its `ownerActionUrl`, and only in the answer to the governor who enrolled it, holding `vtc.payments.manage` unqualified. When the last one lapsed or was refused this is a new one, towards the redirect address the enrolment named.

## Errors

| Code | Meaning | Retryable |
|---|---|---|
| `payments:walletUnavailable` | The Community's Wallet did not answer. Nothing was recorded; the same request may be sent again. | yes |

The framework's standard codes apply as well: `permissionDenied`, and `malformedRequest` for a payload that does not match the schema.

## Repeated requests

Reading changes nothing.

## Security & Privacy

### Data carried

Payment metadata only. No card number, expiry date, security code, credential or token is carried in a request or a response, and the Community MUST refuse a request in which any text member carries what reads as a card number. Text that comes from a seller is the seller's own words and is untrusted.

### Correlation

The Wallet sees one owner, the Community, for every payment made with a community card: it does not learn which member asked. The Community keeps that, and shows it to the card's governors.

### Retention

The Community keeps its cards' records, which member and group each payment was made for, and audit records of every change.
