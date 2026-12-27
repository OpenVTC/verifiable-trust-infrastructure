---
slug: payments/instruments/get
version: "0.1"
title: "Payments — Get Instrument"
summary: "A caller reads one payment instrument and its limits."
status: draft
targetFrameworkVersion: "0.6.0"
category: payments
keywords: [payments, agent-payments, wallet]
parties:
  - role: Owner or Agent
    requirement: REQUIRED
    member: issuer
  - role: Wallet (the Verifiable Trust Agent holding the instrument)
    requirement: REQUIRED
    member: recipient
proofRequirement:
  requirement: OPTIONAL
  rationale: >-
    The task reads and changes nothing. The Wallet authenticates the issuer by the transport (TSP or DIDComm) or
    by its session, and a proof adds nothing a later dispute would rely on.
sideEffects:
  level: none
  rationale: >-
    A read. Nothing at the Wallet changes.
exposure:
  discloses: metadata
  actsAsSubject: true
  ingests: metadata
  rationale: >-
    Payment metadata only: labels, limits, references, sellers and amounts. No card number, credential or token
    is ever carried, in either direction. A card is identified by its brand and last four digits at most.
retention:
  class: transient
  rationale: >-
    Nothing is kept beyond an audit record of the read.
errorCodes:
  - code: payments:instrumentNotFound
    meaning: >-
      No instrument has this identifier, or the caller may not see it. The two are not told apart.
    retryable: false
related:
  - payments/instruments/enrol
  - payments/instruments/list
  - payments/instruments/suspend
  - payments/instruments/resume
  - payments/pay
---

## Abstract

The **Payments — Get Instrument** Trust Task. A caller asks a *Wallet* for one payment instrument and the limits set on it.

It is a member of the `payments/*` family, whose shared definitions are in [`common.schema.json`](../../../_shared/0.1/common.schema.json) and whose conventions are in [`CONVENTIONS.md`](../../../_shared/0.1/CONVENTIONS.md).

## Status of this Document

This specification is a **draft**. It targets framework version 0.6.0 and may change without a version bump while it remains a draft. It is published under an authority of its own, outside the official Trust Tasks registry, while the family is specific to agent payments.

## Conformance

The key words MUST, MUST NOT, REQUIRED, SHOULD, RECOMMENDED, MAY and OPTIONAL are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174) when, and only when, they appear in capitals.

## Authorization

The issuer needs `PaymentInstrumentRead`, and must own the instrument or be able to use it. A request that fails this is refused with the framework's `permissionDenied`.

## Request

The payload is the top-level schema in [`payload.schema.json`](payload.schema.json).

```json
{
  "id": "urn:uuid:0b2d4f6a-8c1e-4a3b-9d5f-7e6c5b4a3d21",
  "type": "https://trust-tasks.affinidi.com/spec/payments/instruments/get/0.1#request",
  "issuer": "did:web:owner.example",
  "recipient": "did:web:wallet.example",
  "issuedAt": "2026-12-16T12:00:00Z",
  "threadId": "urn:uuid:9e1a3c5b-7d2f-4b6e-8a0c-4f2d6b8e0a35",
  "payload": {
    "instrumentId": "ins_7f3k2m"
  }
}
```

## Response

The payload is the sub-schema reachable via `$anchor: "response"` in [`payload.schema.json`](payload.schema.json). Failures use `trust-task-error`, not a `#response` document.

```json
{
  "id": "urn:uuid:5c7e9a1b-3d2f-4e6a-8b0c-1d3f5a7c9e2b",
  "type": "https://trust-tasks.affinidi.com/spec/payments/instruments/get/0.1#response",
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
        "kind": "contextTree",
        "path": "home"
      },
      "status": "active",
      "rails": [
        "org.openvtc.payments.simulated"
      ]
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
    },
    "approval": {
      "lines": [
        {
          "currency": "USD",
          "proof": "above",
          "amount": 2500
        }
      ]
    }
  }
}
```

## Rules

1. An instrument the issuer may not see is answered exactly as one that does not exist.
2. For an instrument that is `pending`, the Wallet MAY ask the rail's provider whether enrolment has finished and, if it has, answer with the instrument `active`. That is the Wallet catching up with the provider, not a change the issuer made.
3. While the instrument is `pending` and its provider needs the owner, the Wallet answers `ownerActionUrl`: the address `payments/instruments/enrol` gave or, where that has lapsed or was used up, a fresh one, with the redirect address the enrolment was bound to. The Wallet MUST include it only when the issuer owns the instrument (for a community instrument, decides for it) and holds `PaymentInstrumentManage`; to any other issuer the answer is the same without it, and does not say that it was left out. The Wallet MUST NOT include it once the instrument is in any other state, and MUST NOT write it to a log or an audit record.

## Errors

| Code | Meaning | Retryable |
|---|---|---|
| `payments:instrumentNotFound` | No instrument has this identifier, or the caller may not see it. The two are not told apart. | no |

The framework's standard codes apply as well: `permissionDenied`, and `malformedRequest` for a payload that does not match the schema.

## Repeated requests

The task changes nothing and may be repeated freely.

## Security & Privacy

### Data carried

Payment metadata only. No card number, expiry date, security code, credential or token is carried in a request or a response, and a Wallet MUST refuse a request in which any text member carries what reads as a card number (`payments:cardDataRefused`). Text that comes from a seller (a name, a description) is the seller's own words and is untrusted: a consumer shows it as such and never acts on it.

`ownerActionUrl` lets whoever holds it try to link an account of their own to the owner's instrument at the provider, so it goes to the owner alone (rule 3). An owner's application opens it and does not store, log or share it.

### Correlation

An instrument's owner is one DID, whichever persona or agent pays with it: the provider and the seller may link payments made with the same card, and the owner is answerable for all of them. A payment `reference` is chosen by the payer and is sent to the seller as the idempotency key, so it SHOULD carry no personal data.

### Retention

Nothing is kept beyond an audit record of the read.
