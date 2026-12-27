# The Stripe Link rail: research (M4)

**Status:** research, 2026-12-18. The decisions in §4 were made the same day,
and the adapter and its host side in `vta-service` are built (§5, §6). Not
yet run against Link.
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

## 4. Decisions (made 2026-12-18)

1. **Each operator registers its own OAuth client.** That keeps decision 2 (no
   shared broker). Every self-hosted VTA that wants the Link rail needs a Stripe
   account and a Stripe review, and Affinidi's own deployment is one such
   operator. The client id and secret are operator configuration, held in the
   VTA's secret store like any adapter secret.
2. **US and Canada only for now, built for any currency.** Nothing in the rail
   names a country or a currency: the owner countries Link serves are a
   descriptor value read from configuration, and a policy line's currency is
   passed through as Link accepts it. When Link widens, the configuration
   changes and the code does not. Everyone else uses x402 and stablecoin
   wallet links meanwhile.
3. **Approval policies later, not now** (as §3).
4. **Bhanu asks Stripe** about test-mode OAuth, pricing, and whether the
   agent-services terms restrict a server holding a person's Link tokens. Until
   test-mode OAuth is confirmed, the rail is tested against the SPT sandbox and
   a recorded OAuth exchange, never a live account.

## 5. The adapter (built 2026-12-18)

`vta_payments::link::LinkRail`, tested against a scripted Link
(`vta-payments/src/link_tests.rs`), including `conformance::run`. Not yet run
against Link. What it does, and what it read to do it:

- **Wire shapes** come from the Stripe docs above and the `stripe/link-cli`
  SDK source (`packages/sdk/src`), read 2026-12-18. The API is
  `https://api.link.com`, JSON bodies, `Authorization: Bearer <access token>`,
  no version header. Spend requests: `POST /spend_requests`,
  `GET /spend_requests/{id}?include=shared_payment_token`,
  `POST /spend_requests/{id}/cancel`, `POST /spend_requests/{id}/request_approval`,
  `GET /spend_requests?include_history=true`. Payment methods:
  `GET /payment-details`. Account: `GET /userinfo`. The idempotency key is a
  body field (`idempotency_key`), not a header. A duplicate create answers
  429 with the original under `error.duplicate_spend_request`.
- **OAuth** is `login.link.com/auth` (code + PKCE `S256`), `/auth/token` and
  `/auth/revoke`, `client_secret_post` with the publishable key as the Bearer
  header, as the docs show. Scopes: `payment_methods.agentic userinfo:read`.
  The refresh token is stored before the access token is used, and one
  refresh runs at a time, because Link rotates it.
- **Grants** live in the host, behind `LinkGrants`: the pending
  authorization (state, owner, PKCE verifier; the state is single use) and the
  refresh token. The owner's application hands back what Link returned
  (§6), and the rail exchanges it through `Rail::finish_enrolment`.
- **Country** is read from `/userinfo` at enrolment and checked against
  `LinkConfig::owner_countries`. An account elsewhere, or with no country, is
  unlinked (revoked at Link and forgotten).
- **Mint** asks only for `shared_payment_token`, refuses an answer of any
  other kind, and refuses a token without the `spt_` prefix. A repeat under
  the key with other terms is `KeyReused` (amount, currency, seller, payment
  method). The VTA's expiry is its own: a spend request lasts at least three
  hours, so the descriptor does not claim the provider enforces expiry.
- **Lookup** after a lost answer lists the grant's spend requests and
  matches `metadata.vta_payment_reference`.

Marked `UNVERIFIED` in the code: the `spt_` prefix on a Link-issued token,
whether the list carries `metadata`, which statuses can still be charged,
and brand and last four digits, which the payment-details list does not
declare (none is shown).

## 6. The host side (built 2026-12-18)

- **Configuration**: `[payments.link]` (`vta_config::LinkPaymentsConfig`):
  the external account holding the client secret (`context`, `account`),
  `client_id`, `publishable_key`, `redirect_uris` (HTTPS, one for each app;
  the earlier single `redirect_uri` still reads), `currencies`
  (default `USD`), `owner_countries` (required, no default) and `test_mode`.
  `test_mode` must agree with `[payments.stripe]`'s when both are set, since
  plain MPP runs in one mode.
- **The client secret** is the secret of an external account of model
  `static-secret`, driver `stripe-link-oauth-client` (`baseUrl`
  `https://login.link.com`; egress `login.link.com`, `api.link.com`), set
  with `external/accounts/secret/set`. `operations::payments::LinkAccountRail`
  reads it at each use, like `StripeAccountRail`, and answers "unavailable"
  until it is set.
- **Grants** are kept in `payments_link_grants` (owner `vta-service`,
  excluded from backup: a refresh token is a provider secret that Link
  replaces at every refresh, so a restored one is spent and the owner links
  again). `state:<state>` holds a waiting authorization for 30 minutes,
  `enrol:<instrument>` names it, `grant:<instrument>` holds the refresh
  token. A state is taken in one step, so two hand-ins exchange once.
- **The return from Link is a Trust Task, not a REST route.** As with the
  calendar connectors, the VTA never receives a redirect: the redirect URI
  is a page of the owner's application, which hands `state` and `code` to
  the VTA with `payments/instruments/authorize/0.1` (the owner's own task,
  `Change::Widens`, audit first, the code never kept, logged or audited).
  The state answers only for the instrument and owner it was issued to; a
  repeat after success converges. So no `REST_EXCEPTIONS` row is needed.
- **Deleting an instrument** ends its link: `delete` calls
  `Rail::forget_enrolment` after the record is gone, which revokes the
  refresh token at Link and forgets it (best effort, logged).

- **Deleting the owner's DID** ends the link too (2026-12-26). The deletion,
  online or offline, `did:webvh` or `did:webs`, alone or with its context,
  records the DID in `payments_link_grants` (`gone:<did>`) before anything is
  destroyed (a `did:webs` once its deactivation is published, which its host
  may refuse). `operations::payments::link_loop` reads those rows every minute
  and at startup: `Payments::end_links_of` revokes credentials issued and not
  used, asks Link to revoke the refresh token, then suspends the instrument
  with its rail binding removed, audited as `payments.instrument.unlink`. A
  provider that is down, or a client Link refuses, keeps the grant for the next
  try (every ten minutes). The row is kept for an hour, so an authorization
  being exchanged meanwhile is ended as well. Removing the owner's *access-list
  entry* alone still leaves the link: nothing is paid with it (payments-tasks.md
  W7), and the entry may be granted again.

## 7. The owner's app (2026-12-26)

Any owner's app that finishes a link does this:

1. Send `payments/instruments/enrol` as the owner, with `redirectUri`: the
   app's own address, exactly as the operator listed it. The answer's
   `ownerActionUrl` is the provider's page.
2. Read `state` and `redirect_uri` from that address. Open it, in the system
   browser or a sign-in window, only if `redirect_uri` is the app's own.
3. Take the address the provider sends the browser to: only at that redirect,
   with that `state`, each member present once. An `error` ends it.
4. Send `payments/instruments/authorize` (`instrumentId`, `state`, `code`),
   signed by the owner's own key and encrypted end to end, within 30 minutes.
   Never store, log or show the code, and never send it twice.
5. On a refusal, read `payments/instruments/get`: the code may have been
   redeemed. For an instrument still `pending`, its answer carries
   `ownerActionUrl` again; go back to step 2.

| App | State | Redirect address to register and list |
|---|---|---|
| Browser plugin console, **Payments** | Built on its `payments` branch. A link that stops is kept; the owner continues it (step 5) or gives up and removes it (user decision, 2026-12-27) | `https://<extension-id>.chromiumapp.org/payments` |
| `pnm payments cards authorize` | Built: the owner pastes the address | Any page that shows its own address |
| `cnm payments cards authorize`, and the VTC console's card page | Built: the governor who enrolled the card pastes the address | Any page that shows its own address |
| Keyring | Not built; needs steps 1–5 and an app link (Universal Link or App Link, never a custom scheme, which another app can claim) | Keyring's to choose |

Built 2026-12-26:

- **A list of addresses.** One VTA serves the plugin and Keyring together.
  `enrol` names one in `redirectUri`; `link::choose_redirect` accepts only an
  exact match, and none named only when one is listed. It runs before anything
  is stored, again in the rail, and again before the code is exchanged. The
  choice is kept on the instrument (`InstrumentRecord::pending_redirect`) and
  with the authorization. `returnUrl` is a different thing: where the browser
  goes when enrolment ends, which this rail does not use.
- **A community names one too.** `payments/community/cards/enrol` takes the same
  `redirectUri`. The VTC shows it to the approving governors and sends it on
  unchanged; it holds no list and never picks one, so the comparison stays in
  the VTA, whose two refusals the VTC answers under their own codes.
- **A community finishes one.** `payments/community/cards/authorize` takes the
  `state` and `code` from the governor who enrolled the card, with their bound
  step-up and no second consent, and the VTC sends `instruments/authorize` as
  the community. The VTC first asks the VTA whether the card is still
  `pending`, so a VTA that is not there spends no code. The code is kept in no
  VTC store: the task is never parked, and no step-up hand-off is minted for it
  (`carries_credential`). Only the enroller may finish because whoever does
  chooses the account, and Link returns nothing the other governors could
  compare. `cards/list` gives the enroller the page again, as
  `instruments/get` does.
- **A lapsed page can be fetched again.** `instruments/get` answers
  `ownerActionUrl` for a `pending` instrument: the same page while its
  authorization waits (30 minutes), else a new one. Only a caller that decides
  for the instrument and holds `payment-instrument-manage` is given it. It is
  in no log and no audit row.

## Sources

- Stripe, Link CLI: <https://docs.stripe.com/agentic-commerce/link-cli>
- Stripe, Link agent wallet OAuth: <https://docs.stripe.com/agentic-commerce/agents/link-agent-wallet/oauth.md>
- Stripe, paying online with the Link wallet: <https://docs.stripe.com/agentic-commerce/agents/link-agent-wallet/use-link-wallet-pay-online.md>
- Stripe, balance and approval policies: <https://docs.stripe.com/agentic-commerce/agents/link-agent-wallet/balance-and-approval-policies.md>
- Stripe, Shared Payment Tokens: <https://docs.stripe.com/agentic-commerce/concepts/shared-payment-tokens.md>
- Stripe, "Giving agents the ability to pay": <https://stripe.com/blog/giving-agents-the-ability-to-pay>
- stripe/link-cli README: <https://github.com/stripe/link-cli/blob/main/README.md>
