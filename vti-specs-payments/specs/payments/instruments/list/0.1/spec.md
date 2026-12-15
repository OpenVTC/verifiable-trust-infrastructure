---
slug: payments/instruments/list
version: "0.1"
title: "Payments — List Instruments"
summary: "A caller lists the payment instruments it may see, optionally only those usable in one context."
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
    Nothing is kept beyond an audit record that the list was read.
related:
  - payments/instruments/enrol
  - payments/instruments/get
  - payments/instruments/suspend
  - payments/instruments/resume
  - payments/pay
---

## Abstract

The **Payments — List Instruments** Trust Task. A caller asks a *Wallet* which payment instruments it may see. An owner sees their own instruments; an agent sees the instruments usable in the contexts it may act in. Each is described by a label, a brand and the last four digits at most.

It is a member of the `payments/*` family, whose shared definitions are in [`common.schema.json`](../../../_shared/0.1/common.schema.json) and whose conventions are in [`CONVENTIONS.md`](../../../_shared/0.1/CONVENTIONS.md).

## Status of this Document

This specification is a **draft**. It targets framework version 0.6.0 and may change without a version bump while it remains a draft. It is published under an authority of its own, outside the official Trust Tasks registry, while the family is specific to agent payments.

## Conformance

The key words MUST, MUST NOT, REQUIRED, SHOULD, RECOMMENDED, MAY and OPTIONAL are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174) when, and only when, they appear in capitals.

## Authorization

The issuer needs `PaymentInstrumentRead`. The Wallet returns only instruments the issuer owns or that are usable in a context the issuer may act in. A request that fails this is refused with the framework's `permissionDenied`.

## Request

The payload is the top-level schema in [`payload.schema.json`](payload.schema.json).

```json
{
  "id": "urn:uuid:0b2d4f6a-8c1e-4a3b-9d5f-7e6c5b4a3d21",
  "type": "https://trust-tasks.affinidi.com/spec/payments/instruments/list/0.1#request",
  "issuer": "did:web:owner.example",
  "recipient": "did:web:wallet.example",
  "issuedAt": "2026-12-16T12:00:00Z",
  "threadId": "urn:uuid:9e1a3c5b-7d2f-4b6e-8a0c-4f2d6b8e0a35",
  "payload": {
    "context": "home/shopping"
  }
}
```

## Response

The payload is the sub-schema reachable via `$anchor: "response"` in [`payload.schema.json`](payload.schema.json). Failures use `trust-task-error`, not a `#response` document.

```json
{
  "id": "urn:uuid:5c7e9a1b-3d2f-4e6a-8b0c-1d3f5a7c9e2b",
  "type": "https://trust-tasks.affinidi.com/spec/payments/instruments/list/0.1#response",
  "issuer": "did:web:wallet.example",
  "recipient": "did:web:owner.example",
  "issuedAt": "2026-12-16T12:00:01Z",
  "threadId": "urn:uuid:9e1a3c5b-7d2f-4b6e-8a0c-4f2d6b8e0a35",
  "payload": {
    "instruments": [
      {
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
      }
    ]
  }
}
```

## Rules

1. The Wallet MUST NOT return an instrument the issuer neither owns nor may use.
2. A response MUST NOT carry more of a card than its brand and last four digits.

## Errors

The framework's standard codes apply as well: `permissionDenied`, and `malformedRequest` for a payload that does not match the schema.

## Repeated requests

The task changes nothing and may be repeated freely.

## Security & Privacy

### Data carried

Payment metadata only. No card number, expiry date, security code, credential or token is carried in a request or a response, and a Wallet MUST refuse a request in which any text member carries what reads as a card number (`payments:cardDataRefused`). Text that comes from a seller (a name, a description) is the seller's own words and is untrusted: a consumer shows it as such and never acts on it.

### Correlation

An instrument's owner is one DID, whichever persona or agent pays with it: the provider and the seller may link payments made with the same card, and the owner is answerable for all of them. A payment `reference` is chosen by the payer and is sent to the seller as the idempotency key, so it SHOULD carry no personal data.

### Retention

Nothing is kept beyond an audit record that the list was read.
