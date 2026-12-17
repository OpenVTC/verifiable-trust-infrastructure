---
slug: payments/governance/set
version: "0.1"
title: "Payments — Set Governance"
summary: "An instrument's owner makes it a community instrument, its administrators make it one person's again, or they change how many of them must approve."
status: draft
targetFrameworkVersion: "0.6.0"
category: payments
keywords: [payments, agent-payments, wallet]
parties:
  - role: Owner (the instrument's owner, or one of a community instrument's administrators)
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
    The Wallet keeps the governance and an audit record of the change, with the governance before and after.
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
    The Wallet keeps the governance and an audit record of the change, with the governance before and after.
errorCodes:
  - code: payments:instrumentNotFound
    meaning: >-
      No instrument has this identifier, or the caller may not see it. The two are not told apart.
    retryable: false
related:
  - payments/instruments/get
  - payments/instruments/enrol
  - payments/scope/set
---

## Abstract

The **Payments — Set Governance** Trust Task. It changes who decides for an instrument. An *Owner* makes their instrument a community instrument, governed by the administrators of the context its scope names; a community instrument's administrators make it one person's again (the issuer's) or change how many of them must approve a change or a payment. To read an instrument's governance, use [`payments/instruments/get`](../../../instruments/get/0.1/spec.md).

It is a member of the `payments/*` family, whose shared definitions are in [`common.schema.json`](../../../_shared/0.1/common.schema.json) and whose conventions are in [`CONVENTIONS.md`](../../../_shared/0.1/CONVENTIONS.md).

## Status of this Document

This specification is a **draft**. It targets framework version 0.6.0 and may change without a version bump while it remains a draft. It is published under an authority of its own, outside the official Trust Tasks registry, while the family is specific to agent payments.

## Conformance

The key words MUST, MUST NOT, REQUIRED, SHOULD, RECOMMENDED, MAY and OPTIONAL are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174) when, and only when, they appear in capitals.

## Authorization

The issuer needs `PaymentInstrumentManage`. On an instrument with no governance the issuer MUST be its owner. On a community instrument the issuer MUST be one of its administrators, and the change is one that widens what may be spent: with two or more administrators it needs `approvals` of them, under the instrument's governance **before** the change. A request that fails this is refused with the framework's `permissionDenied`, or held for the other administrators (`trust-task-next-step`, `continuation: resubmit`) where the Wallet can ask them.

## Request

The payload is the top-level schema in [`payload.schema.json`](payload.schema.json).

```json
{
  "id": "urn:uuid:0b2d4f6a-8c1e-4a3b-9d5f-7e6c5b4a3d21",
  "type": "https://trust-tasks.affinidi.com/spec/payments/governance/set/0.1#request",
  "issuer": "did:web:owner.example",
  "recipient": "did:web:wallet.example",
  "issuedAt": "2026-12-16T12:00:00Z",
  "threadId": "urn:uuid:9e1a3c5b-7d2f-4b6e-8a0c-4f2d6b8e0a35",
  "payload": {
    "instrumentId": "ins_7f3k2m",
    "governance": {
      "kind": "administrators",
      "approvals": 2,
      "paymentApprovals": 1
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
  "type": "https://trust-tasks.affinidi.com/spec/payments/governance/set/0.1#response",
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
      "brand": "visa",
      "lastFour": "4242",
      "scope": {
        "kind": "context",
        "path": "home/shopping"
      },
      "status": "active",
      "rails": [
        "org.openvtc.payments.simulated"
      ],
      "governance": {
        "kind": "administrators",
        "approvals": 2,
        "paymentApprovals": 1
      }
    }
  }
}
```

## Rules

1. Making an instrument a community instrument: the issuer MUST be one of the administrators who would govern it (those who may act in the context its scope names; for a `vta` scope, the Wallet's unrestricted administrators). Otherwise the request is refused with `permissionDenied`: an owner cannot hand an instrument to a group they are not in.
2. Making a community instrument one person's again: the issuer becomes its owner, and decides for it alone from then on. The instrument's other administrators lose every say in it.
3. Changing the numbers of a community instrument (`approvals`, `paymentApprovals`) is decided under the numbers in force before the change, whether the new ones are higher or lower.
4. Mandates, limits, approval rules, scope, history and a standing freeze are kept. A payment already waiting for approval is decided under the governance in force when its approval arrives.
5. A removed instrument's governance cannot be set.

## Errors

| Code | Meaning | Retryable |
|---|---|---|
| `payments:instrumentNotFound` | No instrument has this identifier, or the caller may not see it. The two are not told apart. | no |

The framework's standard codes apply as well: `permissionDenied`, and `malformedRequest` for a payload that does not match the schema.

## Repeated requests

The task is idempotent: setting the governance already in force changes nothing. On a community instrument it is the governance after the change that is compared: an issuer who is already its only administrator and asks to own it does change it.

## Security & Privacy

### Data carried

Payment metadata only. No card number, expiry date, security code, credential or token is carried in a request or a response, and a Wallet MUST refuse a request in which any text member carries what reads as a card number (`payments:cardDataRefused`). Text that comes from a seller (a name, a description) is the seller's own words and is untrusted: a consumer shows it as such and never acts on it.

### Correlation

An instrument's owner is one DID, whichever persona or agent pays with it: the provider and the seller may link payments made with the same card, and the owner is answerable for all of them. A payment `reference` is chosen by the payer and is sent to the seller as the idempotency key, so it SHOULD carry no personal data.

### Retention

The Wallet keeps the governance and an audit record of the change, with the governance before and after.
