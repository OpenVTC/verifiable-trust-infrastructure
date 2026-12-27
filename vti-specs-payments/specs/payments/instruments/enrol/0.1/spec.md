---
slug: payments/instruments/enrol
version: "0.1"
title: "Payments — Enrol Instrument"
summary: "An owner starts enrolling a payment instrument on a rail of the Wallet, with its scope and limits; the card itself is entered at the rail's provider and never travels in a Trust Task."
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
    The Wallet keeps the instrument, its limits and an audit record of the enrolment until the owner deletes it.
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
    The Wallet keeps the instrument, its limits and an audit record of the enrolment until the owner deletes it.
errorCodes:
  - code: payments:railUnknown
    meaning: >-
      The Wallet runs no rail with this identifier.
    retryable: false
  - code: payments:railUnavailable
    meaning: >-
      The rail's provider could not be reached. Nothing was changed.
    retryable: true
  - code: payments:redirectNotAllowed
    meaning: >-
      The `redirectUri` is not one the Wallet's operator lists for the rail, or the rail takes none. Nothing was
      enrolled.
    retryable: false
  - code: payments:redirectRequired
    meaning: >-
      The Wallet's operator lists several redirect addresses for the rail and the request names none. Nothing was
      enrolled.
    retryable: false
  - code: payments:cardDataRefused
    meaning: >-
      A member carried what reads as a card number. The Wallet stores and forwards none, and the request was not
      acted on.
    retryable: false
related:
  - payments/instruments/list
  - payments/instruments/get
  - payments/instruments/suspend
  - payments/instruments/resume
  - payments/pay
---

## Abstract

The **Payments — Enrol Instrument** Trust Task. An *Owner* asks a *Wallet* to enrol a payment instrument on one of its rails. The request names the rail, a label, where the instrument may be used and its limits. It carries nothing of the card: where a rail needs the owner to enter one, the Wallet answers with an address at the rail's provider, and the owner's device goes there. The instrument is `pending` until the provider confirms it, and nothing can be paid with it before then.

It is a member of the `payments/*` family, whose shared definitions are in [`common.schema.json`](../../../_shared/0.1/common.schema.json) and whose conventions are in [`CONVENTIONS.md`](../../../_shared/0.1/CONVENTIONS.md).

## Status of this Document

This specification is a **draft**. It targets framework version 0.6.0 and may change without a version bump while it remains a draft. It is published under an authority of its own, outside the official Trust Tasks registry, while the family is specific to agent payments.

## Conformance

The key words MUST, MUST NOT, REQUIRED, SHOULD, RECOMMENDED, MAY and OPTIONAL are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174) when, and only when, they appear in capitals.

## Authorization

The issuer needs `PaymentInstrumentManage`, and becomes the instrument's owner. Only the owner can later change it. A request that fails this is refused with the framework's `permissionDenied`.

## Request

The payload is the top-level schema in [`payload.schema.json`](payload.schema.json).

```json
{
  "id": "urn:uuid:0b2d4f6a-8c1e-4a3b-9d5f-7e6c5b4a3d21",
  "type": "https://trust-tasks.affinidi.com/spec/payments/instruments/enrol/0.1#request",
  "issuer": "did:web:owner.example",
  "recipient": "did:web:wallet.example",
  "issuedAt": "2026-12-16T12:00:00Z",
  "threadId": "urn:uuid:9e1a3c5b-7d2f-4b6e-8a0c-4f2d6b8e0a35",
  "payload": {
    "label": "Everyday card",
    "railId": "org.openvtc.payments.simulated",
    "scope": {
      "kind": "contextTree",
      "path": "home"
    },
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
            "amount": 30000,
            "count": 40
          },
          "month": {
            "amount": 80000,
            "count": 120
          }
        }
      ]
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
  "type": "https://trust-tasks.affinidi.com/spec/payments/instruments/enrol/0.1#response",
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
      "scope": {
        "kind": "contextTree",
        "path": "home"
      },
      "status": "pending",
      "rails": [
        "org.openvtc.payments.simulated"
      ]
    },
    "ownerActionUrl": "https://provider.example/enrol/es_9d2"
  }
}
```

## Rules

1. The Wallet MUST refuse, with `payments:cardDataRefused`, a request whose `label` or any other member carries what reads as a card number.
2. The Wallet MUST NOT accept a card number, expiry date or security code in any Trust Task. A rail that cannot enrol without one being sent through the Wallet is not a rail this task can use.
3. An instrument MUST NOT be usable for a payment while it is `pending`.
4. With `governance`, the instrument is a community instrument. The Wallet MUST refuse the enrolment with `permissionDenied` unless the issuer is one of the administrators who may act in the context `scope` names. From then on the instrument's governors are those administrators, read from the Wallet's access list when each request arrives and never copied onto the instrument: where one administrator stands, that administrator decides alone, exactly as an owner does; where two or more stand, a request that starts or widens spending is held until `approvals` distinct administrators have approved it, the issuer included, and any one of them may stop the instrument, revoke a mandate or a credential, or cancel a payment. Where none stands, the instrument pays nothing. The issuer stays recorded as `owner` and has no more say than any other administrator.
5. On a rail that enrols by an account link, the provider sends the owner's device, with the authorization, to one redirect address. The Wallet's operator lists the addresses that may be used, one for each application. The Wallet MUST compare `redirectUri` with that list by exact string comparison (RFC 9700 §2.1): no prefix, no pattern, nothing normalised. It MUST refuse any other value with `payments:redirectNotAllowed`, before the instrument is stored or the provider asked. With no `redirectUri`, the Wallet uses the listed address if there is exactly one, and otherwise MUST refuse with `payments:redirectRequired`. A `redirectUri` for a rail that takes none is refused with `payments:redirectNotAllowed`.
6. The address chosen is bound to the enrolment. Every `ownerActionUrl` given for the instrument carries it, and the Wallet exchanges the code of `payments/instruments/authorize` with it and no other.
7. `ownerActionUrl` is given to the issuer only. The Wallet MUST NOT write it to a log or an audit record. It can be read again with `payments/instruments/get` while the instrument is `pending`.

## Errors

| Code | Meaning | Retryable |
|---|---|---|
| `payments:railUnknown` | The Wallet runs no rail with this identifier. | no |
| `payments:railUnavailable` | The rail's provider could not be reached. Nothing was changed. | yes |
| `payments:redirectNotAllowed` | The `redirectUri` is not one the Wallet's operator lists for the rail, or the rail takes none. Nothing was enrolled. | no |
| `payments:redirectRequired` | The Wallet's operator lists several redirect addresses for the rail and the request names none. Nothing was enrolled. | no |
| `payments:cardDataRefused` | A member carried what reads as a card number. The Wallet stores and forwards none, and the request was not acted on. | no |

The framework's standard codes apply as well: `permissionDenied`, and `malformedRequest` for a payload that does not match the schema.

## Repeated requests

A repeated request with the same document `id` inside the Wallet's duplicate window is answered with the first answer and enrols nothing more. A new document is a new instrument.

## Security & Privacy

### Data carried

Payment metadata only. No card number, expiry date, security code, credential or token is carried in a request or a response, and a Wallet MUST refuse a request in which any text member carries what reads as a card number (`payments:cardDataRefused`). Text that comes from a seller (a name, a description) is the seller's own words and is untrusted: a consumer shows it as such and never acts on it.

### Correlation

An instrument's owner is one DID, whichever persona or agent pays with it: the provider and the seller may link payments made with the same card, and the owner is answerable for all of them. A payment `reference` is chosen by the payer and is sent to the seller as the idempotency key, so it SHOULD carry no personal data.

### Retention

The Wallet keeps the instrument, its limits and an audit record of the enrolment until the owner deletes it.
