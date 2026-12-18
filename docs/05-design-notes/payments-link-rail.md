# The Stripe Link rail: research (M4)

**Status:** research only, 2026-12-18. No code until the decisions in §4 are
made.
**Companion to:** [payments.md](payments.md) (§3 rails, §10 deployment modes)
and [payments-plan.md](payments-plan.md) (§4 provider checks: "Third-party
access to Stripe Link wallets", previously *not run*).

What was checked is Stripe's own documentation of the Link agent wallet. The
sources are listed at the end. Where Stripe's pages say nothing, this note says
"not stated". It does not guess.

## 1. What the Link agent wallet is

Link is Stripe's consumer wallet. Since April 2026 an agent can ask it for a
payment credential for one purchase (a **spend request**). The person approves
the request in the Link app, on the web or from a push notification. The
underlying card is never shown to the agent.

| Question | Answer from Stripe's docs | What it means for us |
|---|---|---|
| Can a third party reach a person's wallet? | Yes. It does so as an OAuth 2.0 confidential client (authorization code + PKCE) against `login.link.com`. The client is registered in the Stripe Dashboard (Link settings), with 1–10 HTTPS redirect URIs, in **live mode, after Stripe review**. Calls go to `api.link.com`, and Stripe secret keys do not authenticate them. Whether OAuth works in test mode is not stated. | The plan's risk "a third party cannot register as a Link client" is **retired**. Registration is gated by Stripe review instead. |
| Credential kinds | `card` (the **default**: a network agentic token *or* a single-use virtual card number), `shared_payment_token` (SPT), `link_pay_token` (LPT). | The rail MUST ask only for `shared_payment_token`. The default can return a card number, which would break payments.md §1 rule 1. The guard (`vta_payments::guard`) stays as the backstop. |
| Who approves | Every request, by default: Link web, app or push. A request expires after **30 minutes** without approval. | The rail prompts on every payment. Its descriptor declares that, and it is never offered for unattended spending (VTI-PAY-043). |
| Unattended spending | Possible only through **approval policies**. The person funds a **Link balance** and sets a per-purchase threshold; requests under it are approved automatically (`use_approval_policy`). Each policy belongs to one OAuth client. The balance is available to US customers outside New York. | An open mandate can only be honoured from a pre-funded Link balance, in the US. Card spending stays a prompt every time. |
| Scope of a credential | An SPT carries a currency, a maximum amount and an expiry, and is bound to the seller's Stripe profile (`network_business_profile`, the `--network-id` MPP gives). Link also applies account limits it reports itself (`agent_wallet_spend_limits`: per transaction, daily, 30-day). | This fits MPP (payments.md §8) exactly. The descriptor's provider limits come from `agent_wallet_spend_limits`, read at enrolment and on each status check. |
| Where | Agent payments: **customers in the US and Canada**. The seller may be anywhere. | Personal and community modes get a card rail only for owners in the US and Canada. |
| Server-side client | Yes, as a "hosted agent". The client secret stays on the server, and refresh tokens rotate on every refresh. Stripe says a hosted agent makes the integrator a **data recipient**, responsible for the data it receives. | The VTA operator receives the person's Link data. That needs the legal review that is already pending (payments.md §12). |
| Status and idempotency | A spend request can be retrieved and listed with its payment status. Its states are `created`, `pending_approval`, `requires_action`, `approved`, `submitted`, `succeeded`, `failed`, `denied`, `expired`, `canceled`. An idempotency key (1–255 bytes) returns the original response when repeated. SPTs have webhook events. | The payment `reference` maps onto the idempotency key, and a spend-request lookup backs `Rail::lookup` for `unknown` (VTI-PAY-051, 052). |
| Test mode | `--test` spend requests return a test **card number** and move no money. SPT has a sandbox seller profile on the Stripe API route. Test-mode OAuth: not stated. | The conformance suite can test the SPT path with our test keys. The OAuth path needs a reviewed live client, or Stripe's confirmation that test mode is supported. The test card-number response is never requested. |
| Pricing | Not stated. | Ask Stripe. |

Two routes exist, and the docs don't say how they relate. Link spend requests use
the person's OAuth token. Issuing an SPT directly (`/v1/shared_payment/issued_tokens`)
needs a Stripe secret key and a PaymentMethod on **our** account. The second
route suits the registered-business mode (its own Stripe account), not Link.

## 2. How it fits what is built

- **It fits the rail adapter as designed.** Enrolment is the OAuth consent on the
  owner's device: the card stays in Link and the VTA stores the refresh token and
  the wallet's reference. Minting a credential is a spend request for one SPT,
  bound to the MPP challenge's seller profile, amount and expiry. Lookup is a
  spend-request retrieve. Revoking calls the OAuth revoke endpoint.
- **It fits only as a prompting rail.** Each card payment waits up to 30 minutes
  for the person in the Link app. That is a second approval on top of the VTA's
  own (mandate or consent), on a surface we don't control. An open mandate over
  Link is meaningful only with a Link balance and an approval policy.
- **The descriptor has to say:** credential kind `shared_payment_token` only;
  `prompts_owner: true` (or false only under an approval policy funded by a
  balance); provider limits from `agent_wallet_spend_limits`; hosts
  `login.link.com` and `api.link.com`; modes personal and community; owner
  countries US and CA.

## 3. Recommendation

Build the Link rail as the **personal and community card rail, SPT-only and
prompting**, after the decisions below. It is the only card rail open to a person
without a registered business, and it never hands a card number to us when asked
correctly. Leave approval policies (balance-funded unattended spending) to a
later phase: they are US-only, tied to a pre-funded balance, and let money move
with no prompt on any device we see.

## 4. Decisions needed

1. **Who registers the OAuth client.** Each operator registers its own, which keeps
   decision 2 ("no shared broker"), but every self-hosted VTA then needs a Stripe
   account and a Stripe review. The alternative is one client that Affinidi
   registers for the reference deployment, which makes Affinidi a broker and the
   data recipient for every user. Recommended: each operator registers its own,
   with Affinidi's own deployment as one such operator.
2. **Accept US and Canada only** for card spending in personal and community modes,
   with x402 and stablecoin wallet links for everyone else.
3. **Approval policies later, not now** (as §3).
4. **Ask Stripe** about test-mode OAuth, pricing, and whether the agent-services
   terms restrict a server holding a person's Link tokens.

## Sources

- Stripe, Link CLI: <https://docs.stripe.com/agentic-commerce/link-cli>
- Stripe, Link agent wallet OAuth: <https://docs.stripe.com/agentic-commerce/agents/link-agent-wallet/oauth.md>
- Stripe, paying online with the Link wallet: <https://docs.stripe.com/agentic-commerce/agents/link-agent-wallet/use-link-wallet-pay-online.md>
- Stripe, balance and approval policies: <https://docs.stripe.com/agentic-commerce/agents/link-agent-wallet/balance-and-approval-policies.md>
- Stripe, Shared Payment Tokens: <https://docs.stripe.com/agentic-commerce/concepts/shared-payment-tokens.md>
- Stripe, "Giving agents the ability to pay": <https://stripe.com/blog/giving-agents-the-ability-to-pay>
- stripe/link-cli README: <https://github.com/stripe/link-cli/blob/main/README.md>
