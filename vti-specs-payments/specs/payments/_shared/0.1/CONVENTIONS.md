# The `payments/*` family: conventions

Status: **draft**. Published under an authority of its own, outside the
official Trust Tasks registry, while the family is specific to agent payments.

## 1. The rules every task keeps

1. **No card number, anywhere.** No schema has a member for a card number, an
   expiry date or a security code. A card is entered at a payment provider and
   is known to a Wallet by a brand and its last four digits at most. A Wallet
   refuses a request in which any text carries what reads as a card number.
2. **An agent never holds anything that could pay.** The Wallet obtains a
   credential limited to one seller and one amount, sends it to that seller
   itself, and never returns, logs or stores it.
3. **The Wallet reads the seller and the amount from the seller.** Neither is
   taken from an agent.
4. **Only the owner changes an instrument**: its limits, its status, its
   mandates. No role overrides this.
5. **Absent means refused.** A currency with no limits cannot be spent. With no
   mandate, the owner is asked.
6. **A payment's `reference` is the idempotency key end to end**, from the
   agent's request to the seller. The same reference is the same payment.
7. **Unknown is a state.** While a payment's outcome is not known its budget
   stays held and it is never paid again.
8. **No schema names a provider.** A rail is named by an adapter identifier.

## 2. Family error codes

| Code | Meaning | Retryable |
|---|---|---|
| `payments:instrumentNotFound` | No instrument has this identifier, or the caller may not see it. The two are not told apart. | no |
| `payments:paymentNotFound` | No payment has this reference on this instrument, or the caller may not see it. | no |
| `payments:mandateNotFound` | No mandate has this identifier on this instrument. | no |
| `payments:referenceReused` | The reference names an earlier payment that was asked for with a different instrument, context, target or agent. A reference is one payment. | no |
| `payments:paymentsOutstanding` | The instrument has a payment that is held, submitted or of unknown outcome. It can be deleted once each has ended. | yes |
| `payments:notCancellable` | The payment has gone too far to be withdrawn: a credential may exist, so it runs its course. | no |
| `payments:railUnknown` | The Wallet runs no rail with this identifier. | no |
| `payments:railUnavailable` | The rail's provider could not be reached. Nothing was changed. | yes |
| `payments:cardDataRefused` | A member carried what reads as a card number. The Wallet stores and forwards none, and the request was not acted on. | no |
| `payments:notApprovable` | The payment is not waiting for approval, or the terms do not match what it is waiting for. | no |
| `payments:busy` | Another request changed the instrument's ledger at the same moment. Nothing was changed; the same request may be sent again. | yes |

## 3. Capabilities

| Capability | Lets its holder |
|---|---|
| `PaymentInstrumentRead` | see instruments it owns or may use, their limits, usage and its own mandates |
| `PaymentInstrumentManage` | enrol an instrument, and suspend, resume or delete one it owns |
| `PaymentPolicyManage` | set the limits of an instrument it owns |
| `PaymentPay` | give and revoke mandates on an instrument it owns, and deny a waiting payment |
| `PaymentRequest` | ask for a payment in a context it may act in, and read or withdraw its own |
| `PaymentHistoryRead` | read every payment on an instrument it may see |
| `PaymentHistoryExport` | reserved for the export task |

A capability lets a party ask. Ownership decides: every task that changes an
instrument also requires its issuer to be the instrument's owner.

## 4. Amounts and time

Amounts are whole numbers of the currency's smallest unit. Windows are calendar
windows in UTC; a week starts on Monday. Instants are RFC 3339.

## 5. The owner's approval

A payment that no mandate covers waits (`awaitingApproval`) for the
instrument's owner. A Wallet that can reach the owner asks them through
`task-consent`:

1. **Who is asked.** The request is put to the instrument's owner and to
   nobody else. No approver set, role or capability stands in for the owner,
   and a decision from any other party is not acted on.
2. **What is shown.** The request carries exactly one effect, of kind
   `payment.authorize`. Its `summary` states the amount, the seller's name,
   whether the seller's identity was verified, and the instrument by its
   label and last four digits. Its `detail` carries `instrumentId`,
   `reference`, `agent`, `seller`, `sellerName`, `sellerVerified`, `amount`
   (in the currency's smallest unit), `currency` and `expiresAt`. Every value
   is what the Wallet fetched from the seller and checked; none is the
   agent's text. The seller's name is the seller's own words: a consumer
   shows it as such. No card number, credential or token is carried.
3. **What a decision binds.** The digest the owner signs covers
   `instrumentId`, `reference`, `agent`, `seller` and the amount with its
   currency. A seller that then asks for anything else is asked about again;
   the earlier decision approves nothing.
4. **What a decision does.** An approval is exactly a
   [`payments/mandates/create`](../../mandates/create/0.1/spec.md) with
   `closed` terms for that payment, given by the owner, lapsing with the
   seller's request; a decline is exactly the owner's
   [`payments/cancel`](../../cancel/0.1/spec.md). Each is subject to every
   rule of that task, `PaymentPay` and ownership included. An approval is
   used once.
5. **Asked once.** A Wallet asks once for a payment on given terms. The
   agent asking again while the payment waits does not ask the owner again.
6. **Nothing is paid by the decision.** The payment is carried on when the
   agent next sends [`payments/pay`](../../pay/0.1/spec.md) with the same
   reference.

The request lapses when the seller's request does. A Wallet that cannot reach
the owner leaves the payment waiting; the owner can still decide with the two
tasks above.
