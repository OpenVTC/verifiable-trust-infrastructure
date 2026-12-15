---
slug: payments/mandates/list
version: "0.1"
title: "Payments — List Mandates"
summary: "A caller lists the mandates on a payment instrument."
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
  - payments/mandates/create
  - payments/mandates/revoke
  - payments/pay
---

## Abstract

The **Payments — List Mandates** Trust Task. A caller asks a *Wallet* for the mandates on an instrument. The owner sees all of them; an agent sees its own.

It is a member of the `payments/*` family, whose shared definitions are in [`common.schema.json`](../../../_shared/0.1/common.schema.json) and whose conventions are in [`CONVENTIONS.md`](../../../_shared/0.1/CONVENTIONS.md).

## Status of this Document

This specification is a **draft**. It targets framework version 0.6.0 and may change without a version bump while it remains a draft. It is published under an authority of its own, outside the official Trust Tasks registry, while the family is specific to agent payments.

## Conformance

The key words MUST, MUST NOT, REQUIRED, SHOULD, RECOMMENDED, MAY and OPTIONAL are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174) when, and only when, they appear in capitals.

## Authorization

The issuer needs `PaymentInstrumentRead`. The owner is given every mandate on the instrument; any other issuer only those given to it. A request that fails this is refused with the framework's `permissionDenied`.

## Request

The payload is the top-level schema in [`payload.schema.json`](payload.schema.json).

```json
{
  "id": "urn:uuid:0b2d4f6a-8c1e-4a3b-9d5f-7e6c5b4a3d21",
  "type": "https://trust-tasks.affinidi.com/spec/payments/mandates/list/0.1#request",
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
  "type": "https://trust-tasks.affinidi.com/spec/payments/mandates/list/0.1#response",
  "issuer": "did:web:wallet.example",
  "recipient": "did:web:owner.example",
  "issuedAt": "2026-12-16T12:00:01Z",
  "threadId": "urn:uuid:9e1a3c5b-7d2f-4b6e-8a0c-4f2d6b8e0a35",
  "payload": {
    "mandates": [
      {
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
    ]
  }
}
```

## Rules

1. An agent MUST NOT be shown a mandate given to another agent.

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

### Correlation

An instrument's owner is one DID, whichever persona or agent pays with it: the provider and the seller may link payments made with the same card, and the owner is answerable for all of them. A payment `reference` is chosen by the payer and is sent to the seller as the idempotency key, so it SHOULD carry no personal data.

### Retention

Nothing is kept beyond an audit record of the read.
