---
slug: payments/instruments/frozen
version: "0.1"
title: "Payments — Instrument Frozen"
summary: "A Wallet tells an instrument's owner that the instrument was stopped with payments/freeze: which one, who stopped it, when and why. One-way, with no response."
status: draft
targetFrameworkVersion: "0.6.0"
category: payments
keywords: [payments, agent-payments, wallet]
parties:
  - role: Wallet (the Verifiable Trust Agent holding the instrument)
    requirement: REQUIRED
    member: issuer
  - role: Owner
    requirement: REQUIRED
    member: recipient
proofRequirement:
  requirement: REQUIRED
  rationale: >-
    The owner acts on the notice by looking at their instrument, and a forged one would send them to
    unfreeze a card somebody else wants spending again. The proof shows it came from their own Wallet
    whatever carried it.
sideEffects:
  level: none
  rationale: >-
    A notice. The instrument was already stopped when it was sent, and nothing changes because it
    arrived.
exposure:
  discloses: metadata
  actsAsSubject: false
  ingests: metadata
  rationale: >-
    The instrument's identifier, the owner's own label for it, at most the last four digits of the card,
    who froze it, when and the reason they gave. No card number, credential or token, and nothing about
    any payment or seller.
retention:
  class: transient
  rationale: >-
    The owner's device shows the notice and keeps nothing it could not read again from the instrument's
    `freeze` member.
errorCodes: []
related:
  - payments/freeze
  - payments/unfreeze
  - payments/instruments/get
---

## Abstract

The **Payments — Instrument Frozen** Trust Task. A *Wallet* tells an instrument's owner that somebody stopped the instrument with [`payments/freeze`](../../../freeze/0.1/spec.md): which instrument, who froze it, when, the reason they gave, and how many unused credentials the freeze revoked. A freeze may come from an administrator or an agent, so without this the owner would learn of it only when a payment failed or when they next looked.

It is one-way: there is no `#response`. The instrument's own `freeze` member, read with [`payments/instruments/get`](../../get/0.1/spec.md), is the record; the notice only says to look.

It is a member of the `payments/*` family, whose shared definitions are in [`common.schema.json`](../../../_shared/0.1/common.schema.json) and whose conventions are in [`CONVENTIONS.md`](../../../_shared/0.1/CONVENTIONS.md).

## Status of this Document

This specification is a **draft**. It targets framework version 0.6.0 and may change without a version bump while it remains a draft. It is published under an authority of its own, outside the official Trust Tasks registry, while the family is specific to agent payments.

## Conformance

The key words MUST, MUST NOT, REQUIRED, SHOULD, RECOMMENDED, MAY and OPTIONAL are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174) when, and only when, they appear in capitals.

A conforming **producer** (the Wallet) MUST:

1. Send it when a `payments/freeze` puts a freeze on an instrument that had none, to the instrument's owner and to nobody else. It MUST NOT send one for a freeze sent again while one stands.
2. Send it also when the owner froze the instrument themselves: the owner's other devices learn of it this way.
3. Carry only what the schema admits. `freeze.reason` is the text of whoever froze the instrument, unaltered.
4. Send it after the instrument is stopped, and MUST NOT delay or undo the freeze because the notice could not be signed, sent or delivered. A lost notice costs the owner nothing they cannot read from the instrument.
5. Send it the way it sends the owner any other document unasked, and SHOULD wake the owner's device for it.

A conforming **consumer** (the owner's client) MUST:

1. Act on a notice only when it is proven by its own Wallet, and drop any other silently.
2. Show `freeze.reason` as the text of the party named in `freeze.by`, never as the Wallet's or its own, and never act on it.
3. Treat the notice as a reason to read the instrument, not as its state: an instrument may have been unfrozen since.
4. Never unfreeze on the strength of a notice. Unfreezing is the owner's decision, made with [`payments/unfreeze`](../../../unfreeze/0.1/spec.md).

## Request

The Wallet (`issuer`) sends the owner (`recipient`) a document whose `payload` validates against the top-level schema in [`payload.schema.json`](payload.schema.json). There is no response.

```json
{
  "id": "urn:uuid:7d1c3e5a-9b2f-4c6d-8e0a-2f4b6d8c0e13",
  "type": "https://trust-tasks.affinidi.com/spec/payments/instruments/frozen/0.1",
  "issuer": "did:web:wallet.example",
  "recipient": "did:web:owner.example",
  "issuedAt": "2026-12-16T12:00:01Z",
  "payload": {
    "instrumentId": "ins_7f3k2m",
    "label": "Everyday card",
    "lastFour": "4242",
    "freeze": {
      "by": "did:web:agent.example",
      "at": "2026-12-16T12:00:00Z",
      "reason": "The agent was asked to pay a seller it does not know."
    },
    "credentialsRevoked": 1
  }
}
```

## Response

None. The task is one-way, and its schema declares no `#response` form.

## Security & Privacy

### Data carried

An instrument's identifier, its owner's label for it, at most the last four digits of the card, who froze it, when, the reason given and a count. No card number, credential or token is carried, and nothing about a payment, an amount or a seller.

### Correlation

The notice goes to the owner alone, encrypted to them. A mediator or push service on the way sees that the Wallet sent the owner a document, and nothing of what it says.

### Retention

The owner's client need keep nothing: the instrument's `freeze` member says the same for as long as the freeze stands.
