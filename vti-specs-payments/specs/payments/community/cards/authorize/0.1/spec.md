---
slug: payments/community/cards/authorize
version: "0.1"
title: "Payments — Community — Finish linking a card"
summary: "The governor who enrolled a card by an account link hands the Community the authorization the provider returned, to finish linking it."
status: draft
targetFrameworkVersion: "0.6.0"
category: payments
keywords: [payments, agent-payments, community, oauth]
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
    The task links an account at a payment provider to the community's card. The signed request is the Community's
    evidence of who handed it the authorization, independently of the transport.
issuedAtRequirement:
  requirement: REQUIRED
  rationale: >-
    A re-delivered request must be placeable in the Community's duplicate window and absorbed.
sideEffects:
  level: mutating
  rationale: >-
    The Community's Wallet exchanges the code at the provider, keeps the provider's grant, and may activate the card,
    with an audit record of the change.
exposure:
  discloses: metadata
  actsAsSubject: true
  ingests: credential
  rationale: >-
    The request carries a provider's single-use authorization code, which the Community passes to its Wallet at once
    and keeps nowhere. The response carries payment metadata only. No card number, credential or token is carried in
    the response.
retention:
  class: durable
  rationale: >-
    The Community keeps its cards' records, and its Wallet the provider's grant (sealed) and an audit record of the
    change. Neither keeps the code or the state after the exchange.
errorCodes:
  - code: payments:instrumentNotFound
    meaning: >-
      No community card has this identifier, or the issuer does not govern it. The two are not told apart.
    retryable: false
  - code: payments:authorizationRefused
    meaning: >-
      No authorization is waiting for this card under this `state`, or the provider refused the code. The card is not linked by this request; the governor starts again from the card's `ownerActionUrl` in `payments/community/cards/list`.
    retryable: false
  - code: payments:railUnavailable
    meaning: >-
      The rail's provider could not be reached. The code may have been used up; the governor starts again from the card's `ownerActionUrl` in `payments/community/cards/list`.
    retryable: false
  - code: payments:walletUnavailable
    meaning: >-
      The Community's Wallet did not answer. The code may or may not have been used, and the card is not shown as active. The same `state` and `code` may be sent again: a card that was linked is answered as it stands.
    retryable: true
  - code: payments:walletRefused
    meaning: >-
      The Community's Wallet refused the step. Its own code is carried in `details.code`. Nothing was linked.
    retryable: false
  - code: payments:cardDataRefused
    meaning: >-
      A member carried what reads as a card number. The Community stores and forwards none, and the request was not acted on.
    retryable: false
related:
  - payments/community/cards/enrol
  - payments/community/cards/list
  - payments/instruments/authorize
---

## Abstract

The **Payments — Community — Finish linking a card** Trust Task. Some rails enrol a card by linking an account at the provider (an OAuth 2.0 authorization code grant). `payments/community/cards/enrol` then answers with an `ownerActionUrl` at the provider; the governor approves there; the provider sends the governor's device to the redirect address the enrolment named, with a `state` and a `code`. The governor hands both to the Community with this task, and the Community passes them to its Wallet with [`payments/instruments/authorize`](../../../../instruments/authorize/0.1/spec.md). The Wallet exchanges the code itself, with its own client secret and the code verifier it kept, so the code is of no use to anyone else.

It is a member of the `payments/*` family, whose shared definitions are in [`common.schema.json`](../../../../_shared/0.1/common.schema.json) and whose conventions are in [`CONVENTIONS.md`](../../../../_shared/0.1/CONVENTIONS.md).

## Status of this Document

This specification is a **draft**. It targets framework version 0.6.0 and may change without a version bump while it remains a draft. It is published under an authority of its own, outside the official Trust Tasks registry.

## Conformance

The key words MUST, MUST NOT, REQUIRED, SHOULD, RECOMMENDED, MAY and OPTIONAL are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174) when, and only when, they appear in capitals.

## Authorization

The issuer MUST be an administrator of the Community holding `vtc.payments.manage`, unqualified, as `payments/community/cards/enrol` requires, and MUST be the governor who enrolled the card (`enrolledBy`). Any other governor is refused with the framework's `permissionDenied`: whoever finishes the link chooses the account at the provider, and the governors who consented consented to that governor's enrolment.

The Community MUST ask for the issuer's step-up bound to this request. It asks no other governor's consent again, and MUST NOT hold the request on the administrator action list: the enrolment, with its card name, rail, limits and redirect address, was consented to, and this request can change none of them.

## Request

The payload is the top-level schema in [`payload.schema.json`](payload.schema.json).

```json
{
  "id": "urn:uuid:3f6a8c1e-5b2d-4e7a-9c0f-2d4b6e8a1c3f",
  "type": "https://trust-tasks.affinidi.com/spec/payments/community/cards/authorize/0.1#request",
  "issuer": "did:web:parent.example",
  "recipient": "did:web:community.example",
  "issuedAt": "2026-12-26T12:00:00Z",
  "threadId": "urn:uuid:7a9c1e3b-5d2f-4a6e-8b0c-9d1f3a5c7e2b",
  "payload": {
    "cardId": "ins_7f3k2m",
    "state": "kT9xQ2mV7pL4sR8wZ1nB5cD3fH6jK0aYeU2iO4",
    "code": "c_8Hq2Lm5Wv"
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
  "id": "urn:uuid:1c3e5a7b-9d2f-4e6a-8b0c-3d5f7a9c1e4b",
  "type": "https://trust-tasks.affinidi.com/spec/payments/community/cards/authorize/0.1#response",
  "issuer": "did:web:community.example",
  "recipient": "did:web:parent.example",
  "issuedAt": "2026-12-26T12:00:02Z",
  "threadId": "urn:uuid:7a9c1e3b-5d2f-4a6e-8b0c-9d1f3a5c7e2b",
  "payload": {
    "card": {
      "cardId": "ins_7f3k2m",
      "label": "Link wallet",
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
      "groups": [],
      "enrolledBy": "did:web:parent.example"
    }
  }
}
```

## Rules

1. Only a `pending` card is finished. Any other is answered as it stands, and the Community sends neither the `state` nor the `code` anywhere.
2. The Community MUST read from its Wallet that the card is still `pending` before it sends the code. If the Wallet does not answer that, nothing was sent and the code is unused.
3. The Wallet decides whether the `state` belongs to this card (`payments/instruments/authorize`, rule 2). A `state` made for another card, or by another Community or context, is refused with `payments:authorizationRefused` and links nothing.
4. The `code` is a credential. The Community MUST pass it to its Wallet and nowhere else. It MUST NOT keep it, or put it in a log, an audit record, a duplicate-request record, an administrator action, a step-up hand-off or an error.
5. The Community MUST show the card's status only as its Wallet answers it. A request that failed, or whose answer was lost, never makes a card `active`.
6. The account linked is the one the issuer signed in to at the provider. The provider tells the Community nothing that identifies it, so the Community cannot show it to the other governors.

## Errors

| Code | Meaning | Retryable |
|---|---|---|
| `payments:instrumentNotFound` | No community card has this identifier, or the issuer does not govern it. The two are not told apart. | no |
| `payments:authorizationRefused` | No authorization is waiting for this card under this `state`, or the provider refused the code. The card is not linked by this request; the governor starts again from the card's `ownerActionUrl` in `payments/community/cards/list`. | no |
| `payments:railUnavailable` | The rail's provider could not be reached. The code may have been used up; the governor starts again from the card's `ownerActionUrl` in `payments/community/cards/list`. | no |
| `payments:walletUnavailable` | The Community's Wallet did not answer. The code may or may not have been used, and the card is not shown as active. The same `state` and `code` may be sent again: a card that was linked is answered as it stands. | yes |
| `payments:walletRefused` | The Community's Wallet refused the step. Its own code is carried in `details.code`. Nothing was linked. | no |
| `payments:cardDataRefused` | A member carried what reads as a card number. The Community stores and forwards none, and the request was not acted on. | no |

The framework's standard codes apply as well: `permissionDenied`, and `malformedRequest` for a payload that does not match the schema. The message of a refusal MUST NOT quote the `state` or the `code`.

## Repeated requests

A request repeated with the same `id` is absorbed. The task converges: a repeat after the link succeeded is answered with the card as it stands, and a repeat after it was refused is refused again.

## Security & Privacy

### Data carried

The request carries a provider's authorization code: single use, short-lived, bound by PKCE to a verifier only the Wallet holds, and exchanged only with the Wallet's client secret. It is still a credential while it lives, so the governor's application sends it at once, over an end-to-end transport, and keeps no copy. The response carries payment metadata only. No card number, expiry date, security code, credential or token is carried in a response, and the Community MUST refuse a request in which any text member carries what reads as a card number (`payments:cardDataRefused`).

### Correlation

Linking an account tells the provider which of its customers this Wallet pays for. The Wallet sees one owner, the Community.

### Retention

The Community keeps its cards' records, and its Wallet the provider's grant (sealed) and an audit record of the change. Neither keeps the code or the state after the exchange.
