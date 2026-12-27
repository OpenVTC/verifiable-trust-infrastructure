# Seller test kit: `payments/seller/*`

For a seller (Agent Pay first) building the four Trust Tasks a VTA sends when it
pays: `describe`, `quote`, `pay` and `status`. The kit gives:

- **`requests/`**: the exact documents the VTA sends, signed by a test wallet.
  Check that your route reads each one, verifies its proof and answers it.
- **`cases.json`**: every answer you can give, and what the VTA does with it.
  Check that your route gives the answer the case names for the situation the
  case describes.
- **`wallet.json`**: the test wallet's DID. Accept it only on a test surface.

The specifications are in `vti-specs-payments/specs/payments/seller/*/0.1/`
(draft, provisional authority `https://trust-tasks.affinidi.com`). Where this
kit and a specification disagree, the specification is right; please tell us.

## How the VTA pays you

The agent gives its VTA a target naming you, a surface and a payment point:

```
did:<your DID>?surface=<surfaceId>&point=<pointId>[&request=<requestId>]
```

`request` is present only for a surface priced per charge: the charge request
you opened and gave the buyer's agent. The VTA then:

1. **`describe`** (`requests/describe.json`): reads the surface and finds the
   point. It goes on only if the point takes `sharedPaymentToken`.
2. **`quote`** (`requests/quote.json`, or `quote-per-charge.json` with a
   `requestId`): your amount, payee and expiry. The VTA checks the amount
   against the card's limits and the agent's mandate (or asks the card's
   owner), holds it, and has its provider mint a token limited to exactly that
   amount, that payee and no later than `expiresAt`.
3. **`pay`** (`requests/pay.json`): the quote and the token, sent **once**.
   The token in the sample is a placeholder of the right shape, not a token.
4. **`status`** (`requests/status.json`): asked whenever the outcome of `pay`
   is not clear, and again later while you hold a payment for review.

Every request carries the payment's `reference`. It is the idempotency key end
to end: the same reference with the same terms must get the same answer, and
never a second charge.

## Answers that matter most

- Answer `declined` only when nothing was charged and nothing can be. The VTA
  releases the budget and revokes the token on it.
- When you cannot tell whether your processor charged the token, refuse `pay`
  with `payments:sellerOutcomeUnconfirmed`, never `declined`.
- `paid` always carries a `receipt`. Without one the VTA does not count it as
  paid.
- A refusal of `status` with anything but `payments:sellerSurfaceNotFound`
  or `unavailable` tells the VTA you cannot say, and it then relies on its
  provider alone.
- Refuse with `unavailable` (with `retryAfter` if you like) when you are
  rate limiting or cannot record the request. Before `pay` the VTA asks
  again later; after `pay` it treats the outcome as unknown and asks
  `status`. Any other refusal of `describe` or `quote` ends the payment: the
  VTA does not ask again.
- `payee` in a quote is your Stripe **profile** id (`profile_…`,
  `profile_test_…` in test mode), the `networkId` your MPP challenge carries,
  never your account id (`acct_…`): the VTA asks Stripe for a token limited to
  that profile. Kits before 2026-12-26 showed `acct_…`, which was wrong.
- Your answers must be signed by the DID the target names. An answer the VTA
  cannot attribute to that DID is no answer.

## Transport

Over DIDComm (or TSP) between your DID and the VTA's, never HTTPS: `pay`
carries the token. The VTA waits 10 seconds for each answer. Over DIDComm,
answer in the same envelope type with `thid` set to the request's `threadId`
(it is the DIDComm message's `id` too), and forward the answer through the
mediator in the VTA's DID document when it is not your own.

## Using the requests

The documents were signed when the kit was made, so their `issuedAt` and
`proof.created` are old and addressed to `did:example:agent-pay-gateway`. Use
them to check that you parse, verify (`eddsa-jcs-2022`, the `did:key` resolves
offline) and route them; turn your freshness check off for that test, or ask
us for a set made now and addressed to your DID. We make one with:

```sh
UPDATE_SELLER_TEST_KIT=1 SELLER_DID=did:webvh:… \
  cargo test -p vta-payments seller_test_kit
```

## Keeping the kit honest

`vta-payments`' test `every_case_of_the_seller_test_kit_is_what_the_wallet_does`
runs every case through the VTA's own adapter and fails if the VTA would do
anything other than what the case says, or if a request file is not exactly
what the VTA sends.
