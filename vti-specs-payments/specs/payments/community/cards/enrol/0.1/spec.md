---
slug: payments/community/cards/enrol
version: "0.1"
title: "Payments — Community — Enrol"
summary: "A governor adds a card for the community: the Community enrols it at its Wallet as the card's single owner."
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
  level: mutating
  rationale: >-
    The Community changes the card at its Wallet and keeps an audit record of who asked.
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
  - code: payments:cardDataRefused
    meaning: >-
      A member carried what reads as a card number. The Community stores and forwards none, and the request was not acted on.
    retryable: false
  - code: payments:walletUnavailable
    meaning: >-
      The Community's Wallet did not answer. Nothing was recorded; the same request may be sent again.
    retryable: true
  - code: payments:walletRefused
    meaning: >-
      The Community's Wallet refused the step. Its own code is carried in `details.code`. Nothing was recorded.
    retryable: false
  - code: payments:redirectNotAllowed
    meaning: >-
      The `redirectUri` is not one the operator of the Community's Wallet lists for the rail, character for character, or the rail takes none. Nothing was enrolled.
    retryable: false
  - code: payments:redirectRequired
    meaning: >-
      The operator of the Community's Wallet lists several redirect addresses for the rail and the request names none. Nothing was enrolled.
    retryable: false
related:
  - payments/community/cards/list
  - payments/community/cards/authorize
---

## Abstract

The **Payments — Community — Enrol** Trust Task. A governor adds a card for the community: the Community enrols it at its Wallet as the card's single owner. A community card is held at the Community's own Wallet (its Verifiable Trust Agent) with the Community as its single owner; the Community's administrators decide for it, and its groups spend from it, each under a mandate of its own. See *Community cards in a VTC* in the design note.

It is a member of the `payments/*` family, whose shared definitions are in [`common.schema.json`](../../../../_shared/0.1/common.schema.json) and whose conventions are in [`CONVENTIONS.md`](../../../../_shared/0.1/CONVENTIONS.md).

## Status of this Document

This specification is a **draft**. It targets framework version 0.6.0 and may change without a version bump while it remains a draft. It is published under an authority of its own, outside the official Trust Tasks registry.

## Conformance

The key words MUST, MUST NOT, REQUIRED, SHOULD, RECOMMENDED, MAY and OPTIONAL are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174) when, and only when, they appear in capitals.

## Authorization

The issuer MUST be an administrator of the Community holding `vtc.payments.manage`, unqualified. A request that fails this is refused with the framework's `permissionDenied`.

This task can start or widen spending, so it is consent-gated as the Community's other such acts are: the issuer's step-up bound to this request, then the consent of the community's threshold of the card's other governors, given on the Community's administrator action list (`vtc:action_parked` until then, after which the action runs by itself); in single-administrator mode the issuer's step-up alone, recorded as a waiver.

## Request

The payload is the top-level schema in [`payload.schema.json`](payload.schema.json).

```json
{
  "id": "urn:uuid:0b2d4f6a-8c1e-4a3b-9d5f-7e6c5b4a3d21",
  "type": "https://trust-tasks.affinidi.com/spec/payments/community/cards/enrol/0.1#request",
  "issuer": "did:web:parent.example",
  "recipient": "did:web:community.example",
  "issuedAt": "2026-12-17T12:00:00Z",
  "threadId": "urn:uuid:9e1a3c5b-7d2f-4b6e-8a0c-4f2d6b8e0a35",
  "payload": {
    "label": "Family card",
    "railId": "org.openvtc.payments.stripe",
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
    }
  },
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
  "type": "https://trust-tasks.affinidi.com/spec/payments/community/cards/enrol/0.1#response",
  "issuer": "did:web:community.example",
  "recipient": "did:web:parent.example",
  "issuedAt": "2026-12-17T12:00:01Z",
  "threadId": "urn:uuid:9e1a3c5b-7d2f-4b6e-8a0c-4f2d6b8e0a35",
  "payload": {
    "card": {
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
    },
    "ownerActionUrl": "https://provider.example/link/abc"
  }
}
```

## Rules

1. The Community MUST enrol the card at its Wallet with itself as the owner, scoped to the context it holds its cards in, and with an approval rule of `never` for every currency of `policy`: the governors' step-up in the Community is the presence proof, and the Community cannot prove presence to the Wallet.
2. The Community MUST NOT accept, store or forward a card number, expiry date or security code: they are given to the provider at `ownerActionUrl`, never to the Community.
3. The card is open to no group until `payments/community/groups/open` opens it to one.
4. The Community records which governor enrolled it.
5. On a rail that enrols by an account link, the provider returns the cardholder's device, with the authorization, to one redirect address. The Community MUST pass `redirectUri` to its Wallet exactly as the request carries it, and MUST NOT normalise it, replace it or choose one itself. With no `redirectUri` it MUST send none. The Wallet alone decides, by the exact comparison of `payments/instruments/enrol` (rule 5 there), and its refusals are answered as `payments:redirectNotAllowed` and `payments:redirectRequired`.
6. `redirectUri` is part of what the other governors approve, so it MUST be shown to them with the card's name, rail and limits.
7. A card that an account link enrols stays `pending` until the governor who enrolled it finishes the link with `payments/community/cards/authorize`.

## Errors

| Code | Meaning | Retryable |
|---|---|---|
| `payments:cardDataRefused` | A member carried what reads as a card number. The Community stores and forwards none, and the request was not acted on. | no |
| `payments:walletUnavailable` | The Community's Wallet did not answer. Nothing was recorded; the same request may be sent again. | yes |
| `payments:walletRefused` | The Community's Wallet refused the step. Its own code is carried in `details.code`. Nothing was recorded. | no |
| `payments:redirectNotAllowed` | The `redirectUri` is not one the operator of the Community's Wallet lists for the rail, character for character, or the rail takes none. Nothing was enrolled. | no |
| `payments:redirectRequired` | The operator of the Community's Wallet lists several redirect addresses for the rail and the request names none. Nothing was enrolled. | no |

The framework's standard codes apply as well: `permissionDenied`, and `malformedRequest` for a payload that does not match the schema.

## Repeated requests

A request repeated with the same `id` is absorbed. A consent-gated request sent again while it waits on the action list points at the waiting action and asks nothing again.

## Security & Privacy

### Data carried

Payment metadata only. No card number, expiry date, security code, credential or token is carried in a request or a response, and the Community MUST refuse a request in which any text member carries what reads as a card number. Text that comes from a seller is the seller's own words and is untrusted.

### Correlation

The Wallet sees one owner, the Community, for every payment made with a community card: it does not learn which member asked. The Community keeps that, and shows it to the card's governors.

### Retention

The Community keeps its cards' records, which member and group each payment was made for, and audit records of every change.
