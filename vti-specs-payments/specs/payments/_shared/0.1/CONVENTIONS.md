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
9. **A sign-in key never spends alone.** Where a Community accepts a browser key a member's sign-in armed, it reads with it; a payment it signs names a `maxAmount` and waits for the member's operation-bound step-up from one of the member's own factors.
10. **A member's payment approver answers their payments and nothing else.** A member enrols and removes their own payment approvers (`payments/community/approvers/*`), signing with their own DID. Anchored on that DID, a payment approver answers only the member's own `payments/community/pay` step-ups: it never answers an administrative act, never counts as a factor the member holds elsewhere, and never stands in for an administrator's passkey. The same key may later be enrolled as the member's step-up approver, through that enrolment's own anchor and proof of possession; it then answers what a step-up approver answers. It is never bound to anyone else, and once removed is never bound again. Because a payment approver rests on the member's DID, the Community also keeps it from outliving a compromise of that DID: a member holding a live payment approver enrols another only with one of them approving that enrolment; after the member's last payment approver is removed, by the member or by a change of keys, a new one is not enrolled for 72 hours; every approver is removed when the keys of the member's DID document change; and every enrolment and removal is told to the member's approvers (`payments/community/approvers/notices`), which read it signing as themselves, so a DID the member no longer controls cannot hide it.
11. **A card can ask the member's device for every payment.** A governor may set `memberStepUp` on a card (`payments/community/cards/limits`) or on a group's opening (`payments/community/groups/open`): `always`, or `above` an amount. While either applies, a payment the member signs with their own DID takes the member's operation-bound step-up from one of the member's own factors, exactly as one from a sign-in key does (rule 9), and names a `maxAmount`. Absent, or `off`, a payment signed with the member's own DID needs no step-up.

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
| `payments:authorizationRefused` | No authorization the Wallet started for this instrument is waiting under this `state`, or the provider refused the code. Nothing was linked (`payments/instruments/authorize`, `payments/community/cards/authorize`). | no |
| `payments:redirectNotAllowed` | The `redirectUri` is not one the Wallet's operator lists for the rail, character for character, or the rail takes none (`payments/instruments/enrol`, `payments/community/cards/enrol`). Nothing was enrolled. | no |
| `payments:redirectRequired` | The Wallet's operator lists several redirect addresses for the rail and the request names none (`payments/instruments/enrol`, `payments/community/cards/enrol`). Nothing was enrolled. | no |
| `payments:notApprovable` | The payment is not waiting for approval, or the terms do not match what it is waiting for. | no |
| `payments:busy` | Another request changed the instrument's ledger at the same moment. Nothing was changed; the same request may be sent again. | yes |
| `payments:groupNotFound` | No group of the Community has this identifier (community tasks). | no |
| `payments:walletUnavailable` | The Community's Wallet did not answer. Nothing was recorded; the same request may be sent again (community tasks). | yes |
| `payments:enrollmentNotFound` | No payment-approver enrolment with this identifier is open for the caller, or it lapsed (community tasks). | no |
| `payments:statementInvalid` | The approver's statement is not a valid enrolment statement for this enrolment (community tasks). | no |
| `payments:approverNotDistinct` | The approver is a key the member already signs with, or a party with standing of its own (community tasks). | no |
| `payments:approverAlreadyBound` | The approver is bound already, or was bound and removed (community tasks). | no |
| `payments:approverNotFound` | The member holds no live payment approver with this DID (community tasks). | no |
| `payments:tooManyApprovers` | The member already holds five payment approvers (community tasks). | no |
| `payments:enrollmentCoolingOff` | The member's last payment approver was removed less than 72 hours ago; a new one can be enrolled after `details.retryAfter` (community tasks). | yes |
| `payments:walletRefused` | The Community's Wallet refused the step; its own code is in `details.code`. Nothing was recorded (community tasks). | no |

## 3. Capabilities

| Capability | Lets its holder |
|---|---|
| `PaymentInstrumentRead` | see instruments it owns or may use, their limits, usage and its own mandates |
| `PaymentInstrumentManage` | enrol an instrument, and suspend, resume, unfreeze, delete or change the scope of one it owns; freeze one it may see |
| `PaymentPolicyManage` | set the limits and the retention of an instrument it owns |
| `PaymentPay` | give and revoke mandates on an instrument it owns, deny a waiting payment, revoke the credential of a payment in flight, and keep a note or a flag on one of its payments |
| `PaymentRequest` | ask for a payment in a context it may act in, and read or withdraw its own; freeze an instrument it may use |
| `PaymentHistoryRead` | read every payment on an instrument it may see |
| `PaymentHistoryExport` | take a copy of the payments, histories and receipts of an instrument it owns, or of one it may see and holds `PaymentHistoryRead` for |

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
   (in the currency's smallest unit), `currency`, `expiresAt` and
   `userVerification` (item 7). Every value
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

7. **Proof that the owner was there.** An instrument's approval rules
   (`ApprovalPolicy`, set with
   [`payments/policy/set`](../../policy/set/0.1/spec.md)) say, by currency,
   when an approval must carry a proof of user verification beyond the
   device's signature: `always`, `never`, or `above` an amount. A currency
   with no rule, and an instrument with none, always need it. The effect's
   `detail` carries `userVerification`: `required` or `notRequired`, as the
   rules stand when the owner is asked. The rules are read again when the
   decision arrives, and that reading decides. A Wallet accepts as proof:
   - the decision's `evidence` of kind `webauthn`: an assertion with user
     verification over the decision's `challenge`, by a passkey enrolled to
     the owner;
   - where the owner's device has a user-verification key enrolled with the
     Wallet: a second `task-consent/decision` by that key, approving the same
     `challenge` and `payloadDigest`, carried in the decision's
     `ext["org.openvtc.uv-consent"].decision`; or, for a PIN the Wallet
     checks, its proof over the `payloadDigest` in
     `ext["org.openvtc.uv-consent"].pinProof`.
   An approval that needs a proof and carries none, or carries one that does
   not verify, is refused and changes nothing: the payment still waits and
   the owner can decide again. A decline never needs one. Evidence that is
   present is always verified, needed or not.

The owner's own `payments/mandates/create` is not an approval on a device and
these rules do not apply to it; a Wallet's policy for that task does.

The request lapses when the seller's request does. A Wallet that cannot reach
the owner leaves the payment waiting; the owner can still decide with the two
tasks above.
