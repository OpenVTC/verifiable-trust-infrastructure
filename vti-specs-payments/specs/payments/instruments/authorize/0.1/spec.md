---
slug: payments/instruments/authorize
version: "0.1"
title: "Payments — Authorize Instrument"
summary: "An owner hands the Wallet the authorization a provider returned to their device, to finish enrolling an instrument."
status: draft
targetFrameworkVersion: "0.6.0"
category: payments
keywords: [payments, agent-payments, wallet, oauth]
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
    The task links an account at a payment provider to the owner's instrument. The signed request is the Wallet's
    evidence that the owner, and no one else, handed it the authorization. The response proof is RECOMMENDED so the
    issuer can show what the Wallet answered.
issuedAtRequirement:
  requirement: REQUIRED
  rationale: >-
    The task is consequential, so a re-delivered request must be placeable in the Wallet's duplicate window and
    absorbed.
sideEffects:
  level: mutating
  rationale: >-
    The Wallet exchanges the code at the provider, keeps the provider's grant, and may activate the instrument,
    with an audit record of the change.
exposure:
  discloses: metadata
  actsAsSubject: true
  ingests: credential
  rationale: >-
    The request carries a provider's single-use authorization code, which the Wallet exchanges at once and keeps
    nowhere. The response carries payment metadata only. No card number, credential or token is carried in the
    response.
retention:
  class: durable
  rationale: >-
    The Wallet keeps the provider's grant (sealed) for as long as the instrument exists, and an audit record of the
    change. It keeps neither the code nor the state.
errorCodes:
  - code: payments:instrumentNotFound
    meaning: >-
      No instrument has this identifier, or the caller may not see it. The two are not told apart.
    retryable: false
  - code: payments:authorizationRefused
    meaning: >-
      No authorization the Wallet started for this instrument is waiting under this `state`, or the provider refused
      the code. Nothing was linked; the owner starts again from `payments/instruments/get`.
    retryable: false
  - code: payments:railUnavailable
    meaning: >-
      The rail's provider could not be reached. The authorization may have been used up; the owner starts again from
      `payments/instruments/get`.
    retryable: false
  - code: payments:cardDataRefused
    meaning: >-
      A member carried what reads as a card number. The Wallet stores and forwards none, and the request was not
      acted on.
    retryable: false
related:
  - payments/instruments/enrol
  - payments/instruments/get
---

## Abstract

The **Payments — Authorize Instrument** Trust Task. Some rails enrol an instrument by linking an account the owner already has at the provider (an OAuth 2.0 authorization code grant). The Wallet answers `payments/instruments/enrol` with an `ownerActionUrl` at the provider; the owner approves there; the provider sends the owner's device to the redirect address the Wallet's operator registered, with a `state` and a `code`. The owner's application hands both to the Wallet with this task. The Wallet exchanges the code itself, with its own client secret and the code verifier it kept, so the code is of no use to anyone else.

It is a member of the `payments/*` family, whose shared definitions are in [`common.schema.json`](../../../_shared/0.1/common.schema.json) and whose conventions are in [`CONVENTIONS.md`](../../../_shared/0.1/CONVENTIONS.md).

## Status of this Document

This specification is a **draft**. It targets framework version 0.6.0 and may change without a version bump while it remains a draft. It is published under an authority of its own, outside the official Trust Tasks registry, while the family is specific to agent payments.

## Conformance

The key words MUST, MUST NOT, REQUIRED, SHOULD, RECOMMENDED, MAY and OPTIONAL are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174) when, and only when, they appear in capitals.

## Authorization

The issuer needs `PaymentInstrumentManage` and MUST be the instrument's owner (for a community instrument, one who decides for it). No other party can authorize it, whatever its role. A request that fails this is refused with the framework's `permissionDenied`.

## Request

The payload is the top-level schema in [`payload.schema.json`](payload.schema.json).

```json
{
  "id": "urn:uuid:3f6a8c1e-5b2d-4e7a-9c0f-2d4b6e8a1c3f",
  "type": "https://trust-tasks.affinidi.com/spec/payments/instruments/authorize/0.1#request",
  "issuer": "did:web:owner.example",
  "recipient": "did:web:wallet.example",
  "issuedAt": "2026-12-18T12:00:00Z",
  "threadId": "urn:uuid:7a9c1e3b-5d2f-4a6e-8b0c-9d1f3a5c7e2b",
  "payload": {
    "instrumentId": "ins_7f3k2m",
    "state": "kT9xQ2mV7pL4sR8wZ1nB5cD3fH6jK0aYeU2iO4",
    "code": "c_8Hq2Lm5Wv"
  },
  "proof": {
    "type": "DataIntegrityProof",
    "cryptosuite": "eddsa-jcs-2022",
    "created": "2026-12-18T12:00:00Z",
    "verificationMethod": "did:web:owner.example#key-1",
    "proofPurpose": "authentication",
    "proofValue": "z3Kp8sR2tYcM7wB1hV6kQ9xL5dF4gJ3aWe1uT2oZnC7iK3pD6mH9yS8vE5bX4rA1jU7lG2fO6qN9tZ3zK8cW5mY2"
  }
}
```

## Response

The payload is the sub-schema reachable via `$anchor: "response"` in [`payload.schema.json`](payload.schema.json). Failures use `trust-task-error`, not a `#response` document.

```json
{
  "id": "urn:uuid:1c3e5a7b-9d2f-4e6a-8b0c-3d5f7a9c1e4b",
  "type": "https://trust-tasks.affinidi.com/spec/payments/instruments/authorize/0.1#response",
  "issuer": "did:web:wallet.example",
  "recipient": "did:web:owner.example",
  "issuedAt": "2026-12-18T12:00:02Z",
  "threadId": "urn:uuid:7a9c1e3b-5d2f-4a6e-8b0c-9d1f3a5c7e2b",
  "payload": {
    "instrument": {
      "instrumentId": "ins_7f3k2m",
      "kind": "ownerCard",
      "owner": "did:web:owner.example",
      "label": "Link wallet",
      "scope": {
        "kind": "vta"
      },
      "status": "active",
      "rails": [
        "com.stripe.link.shared-payment-token"
      ]
    }
  }
}
```

## Rules

1. Only an instrument that is `pending` on a rail enrolled by an account link is authorized. Any other is answered as it stands, and nothing is sent to the provider.
2. The `state` MUST name an authorization the Wallet started for **this** instrument. A `state` the Wallet made for another instrument is refused with `payments:authorizationRefused`, even when the same owner started both. A `state` is used once: the Wallet forgets it before it sends the code to the provider.
3. The Wallet exchanges the code with its own client credentials and the code verifier it kept (PKCE). It MUST NOT keep the code, MUST NOT write it to a log or an audit record, and MUST NOT send it anywhere but the provider's token endpoint.
4. After a successful exchange the Wallet asks the rail to settle the enrolment, as `payments/instruments/get` does, and answers with the instrument as it then stands.
5. A rail that enrols no instrument by an account link answers `payments:authorizationRefused`.

## Errors

| Code | Meaning | Retryable |
|---|---|---|
| `payments:instrumentNotFound` | No instrument has this identifier, or the caller may not see it. The two are not told apart. | no |
| `payments:authorizationRefused` | No authorization the Wallet started for this instrument is waiting under this `state`, or the provider refused the code. Nothing was linked; the owner starts again from `payments/instruments/get`. | no |
| `payments:railUnavailable` | The rail's provider could not be reached. The authorization may have been used up; the owner starts again from `payments/instruments/get`. | no |
| `payments:cardDataRefused` | A member carried what reads as a card number. The Wallet stores and forwards none, and the request was not acted on. | no |

The framework's standard codes apply as well: `permissionDenied`, and `malformedRequest` for a payload that does not match the schema.

## Repeated requests

The task converges. A repeat after the authorization succeeded finds the `state` used and the instrument's grant in place, and is answered with the instrument as it stands. A repeat after it failed is refused again.

## Security & Privacy

### Data carried

The request carries a provider's authorization code: single use, short-lived, bound by PKCE to a verifier only the Wallet holds, and exchanged only with the Wallet's client secret. It is still a credential while it lives, so the owner's application sends it to the Wallet at once, over an end-to-end transport, and keeps no copy. The response carries payment metadata only. No card number, expiry date, security code, credential or token is carried in a response, and a Wallet MUST refuse a request in which any text member carries what reads as a card number (`payments:cardDataRefused`).

### Correlation

Linking an account tells the provider which of its customers this Wallet pays for. The provider's grant is held for that one instrument, and deleting the instrument ends it at the provider.

### Retention

The Wallet keeps the provider's grant (sealed) for as long as the instrument exists, and an audit record of the change. It keeps neither the code nor the state.
