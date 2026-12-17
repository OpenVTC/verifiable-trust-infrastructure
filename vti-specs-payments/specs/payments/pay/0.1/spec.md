---
slug: payments/pay
version: "0.1"
title: "Payments — Pay"
summary: "An agent asks the Wallet to pay a seller: the Wallet fetches the seller's own request, checks it against the owner's limits and mandates, pays inside them, and answers with where the payment stands; the agent never holds anything that could pay."
status: draft
targetFrameworkVersion: "0.6.0"
category: payments
keywords: [payments, agent-payments, wallet]
parties:
  - role: Agent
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
    The Wallet keeps the payment, every state it passed through, and audit records of each step. It never keeps
    a credential.
consequences:
  - "The owner's budget is held as soon as the payment is authorised, before anything is sent to the seller."
  - "A payment whose outcome is unknown keeps its budget held until the seller or the provider says what happened."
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
    The Wallet keeps the payment, every state it passed through, and audit records of each step. It never keeps
    a credential.
maxDocumentBytes:
  response: 2097152
  rationale: >-
    The response may carry what the seller served, at most 1 MiB before encoding.
errorCodes:
  - code: payments:instrumentNotFound
    meaning: >-
      No instrument has this identifier, or the caller may not see it. The two are not told apart.
    retryable: false
  - code: payments:referenceReused
    meaning: >-
      The reference names an earlier payment that was asked for with a different instrument, context, target,
      agent, `mandateId` or `maxAmount`. A reference is one payment.
    retryable: false
  - code: payments:cardDataRefused
    meaning: >-
      A member carried what reads as a card number. The Wallet stores and forwards none, and the request was not
      acted on.
    retryable: false
  - code: payments:busy
    meaning: >-
      Another request changed the instrument's ledger at the same moment. Nothing was changed; the same request
      may be sent again.
    retryable: true
related:
---

## Abstract

The **Payments — Pay** Trust Task. An *Agent* asks a *Wallet* to pay for something at an address. The agent names the instrument, the context and the address, and gives its own `reference`. It does not say who is paid or how much: the Wallet fetches the seller's request itself and reads both from it. If a mandate covers the payment the Wallet pays; otherwise the payment waits for the owner, who approves it with [`payments/mandates/create`](../../mandates/create/0.1/spec.md). The Wallet obtains a credential limited to that seller and amount, sends it to the seller itself, and records the result. No credential, token or card detail is ever returned to the agent.

It is a member of the `payments/*` family, whose shared definitions are in [`common.schema.json`](../../_shared/0.1/common.schema.json) and whose conventions are in [`CONVENTIONS.md`](../../_shared/0.1/CONVENTIONS.md).

## Status of this Document

This specification is a **draft**. It targets framework version 0.6.0 and may change without a version bump while it remains a draft. It is published under an authority of its own, outside the official Trust Tasks registry, while the family is specific to agent payments.

## Conformance

The key words MUST, MUST NOT, REQUIRED, SHOULD, RECOMMENDED, MAY and OPTIONAL are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174) when, and only when, they appear in capitals.

## Authorization

The issuer needs `PaymentRequest` and MUST be able to act in `context`. The instrument MUST be usable in `context`. Holding the capability lets an agent ask; what is paid is decided by the owner's limits and mandates. A request that fails this is refused with the framework's `permissionDenied`.

## Request

The payload is the top-level schema in [`payload.schema.json`](payload.schema.json).

```json
{
  "id": "urn:uuid:0b2d4f6a-8c1e-4a3b-9d5f-7e6c5b4a3d21",
  "type": "https://trust-tasks.affinidi.com/spec/payments/pay/0.1#request",
  "issuer": "did:web:agent.example",
  "recipient": "did:web:wallet.example",
  "issuedAt": "2026-12-16T12:00:00Z",
  "threadId": "urn:uuid:9e1a3c5b-7d2f-4b6e-8a0c-4f2d6b8e0a35",
  "payload": {
    "reference": "order-2026-12-16-001",
    "instrumentId": "ins_7f3k2m",
    "context": "home/shopping",
    "target": "https://seller.example/forecast"
  },
  "proof": {
    "type": "DataIntegrityProof",
    "cryptosuite": "eddsa-jcs-2022",
    "created": "2026-12-16T12:00:00Z",
    "verificationMethod": "did:web:agent.example#key-1",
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
  "type": "https://trust-tasks.affinidi.com/spec/payments/pay/0.1#response",
  "issuer": "did:web:wallet.example",
  "recipient": "did:web:agent.example",
  "issuedAt": "2026-12-16T12:00:01Z",
  "threadId": "urn:uuid:9e1a3c5b-7d2f-4b6e-8a0c-4f2d6b8e0a35",
  "payload": {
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
    "next": "paid",
    "delivery": {
      "contentType": "application/json",
      "body": "eyJmb3JlY2FzdCI6InN1bm55In0"
    }
  }
}
```

## Rules

1. The Wallet MUST take the seller and the amount from the request it fetched from `target`, and MUST NOT take either from the agent. A `target` that is a DID URL names a seller that speaks the `payments/seller/*` tasks: `did:…?surface=<surfaceId>&point=<pointId>[&request=<requestId>]`. The Wallet asks that DID for a quote and pays it; the seller is verified by the DID that signs its answers, and the Wallet sends those tasks only over a transport encrypted to that DID.
2. The Wallet MUST check every limit and place the hold in one step, so that two payments cannot both pass a limit that only one fits.
3. With no mandate covering the payment, the Wallet MUST NOT pay; it answers `awaitingApproval` and asks the owner.
4. The Wallet MUST NOT pay a seller whose identity did not verify unless the Wallet's operator has allowed unverified sellers; and an unverified seller is never covered by an open mandate for `anyVerified`.
5. A credential MUST be limited to the seller and amount of the payment, sent only to that seller, and never returned in a response, written to a log or stored.
6. While a payment's outcome is unknown the Wallet MUST NOT pay again and MUST keep its budget held. It ends the payment unpaid only once no credential for it can still be charged.
7. A payment that the limits refuse is answered with `next` `ended` and `payment.reason` `overBudget`, not with an error: it is a payment that was asked for and denied, and it is in the history.
8. With `mandateId`, the Wallet MUST refuse with `payments:mandateNotFound` unless that mandate is an open mandate on the instrument given to the issuer, and only it covers the payment: no other open mandate does. A closed mandate the owner gives for this payment still covers it, so a payment outside the named mandate waits for the owner as any other does.
9. With `maxAmount`, the Wallet MUST end the payment `denied` with reason `overMaxAmount` before anything is held when the seller's amount is greater than `maxAmount` or in another currency. `maxAmount` is a ceiling the caller agrees to, not the amount: rule 1 still holds. A seller's terms that change later are checked against it again.

## Errors

| Code | Meaning | Retryable |
|---|---|---|
| `payments:instrumentNotFound` | No instrument has this identifier, or the caller may not see it. The two are not told apart. | no |
| `payments:referenceReused` | The reference names an earlier payment that was asked for with a different instrument, context, target, agent, `mandateId` or `maxAmount`. A reference is one payment. | no |
| `payments:mandateNotFound` | `mandateId` names no open mandate on this instrument given to the issuer. | no |
| `payments:cardDataRefused` | A member carried what reads as a card number. The Wallet stores and forwards none, and the request was not acted on. | no |
| `payments:busy` | Another request changed the instrument's ledger at the same moment. Nothing was changed; the same request may be sent again. | yes |

The framework's standard codes apply as well: `permissionDenied`, and `malformedRequest` for a payload that does not match the schema.

## Repeated requests

The task is idempotent on `reference`. A request with a reference the Wallet has seen, and the same instrument, context, target, `mandateId` and issuer, carries the payment on from where it stands and answers with it; it never starts a second payment. The same reference with any of those different is refused with `payments:referenceReused`.

## Security & Privacy

### Data carried

Payment metadata only. No card number, expiry date, security code, credential or token is carried in a request or a response, and a Wallet MUST refuse a request in which any text member carries what reads as a card number (`payments:cardDataRefused`). Text that comes from a seller (a name, a description) is the seller's own words and is untrusted: a consumer shows it as such and never acts on it.

### Correlation

An instrument's owner is one DID, whichever persona or agent pays with it: the provider and the seller may link payments made with the same card, and the owner is answerable for all of them. A payment `reference` is chosen by the payer and is sent to the seller as the idempotency key, so it SHOULD carry no personal data.

### Retention

The Wallet keeps the payment, every state it passed through, and audit records of each step. It never keeps a credential.
