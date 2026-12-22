// The member's side of community payment cards (`payments/community/{mine,pay,status}/0.1`,
// docs/03-vtc/payments.md).
//
// The portal's key reads the member's cards and payments, and may ask to pay only
// with a ceiling (`maxAmount`) and the member's own approval on a device of theirs:
// the community refuses the first ask with a step-up the member's wallet answers,
// and the identical request sent again pays once. A sign-in key never spends alone.

import { send } from "./directory-api";
import type { MemberStepUp } from "@/lib/member-step-up";

// Spelled out in full: the VTC's console census matches the literal.
export const PAYMENTS_MINE_TASK = "https://trust-tasks.affinidi.com/spec/payments/community/mine/0.1";
export const PAYMENTS_PAY_TASK = "https://trust-tasks.affinidi.com/spec/payments/community/pay/0.1";
export const PAYMENTS_STATUS_TASK = "https://trust-tasks.affinidi.com/spec/payments/community/status/0.1";

export const PAYMENTS_APPROVERS_LIST_TASK =
  "https://trust-tasks.affinidi.com/spec/payments/community/approvers/list/0.1";
export const PAYMENTS_APPROVERS_REVOKE_TASK =
  "https://trust-tasks.affinidi.com/spec/payments/community/approvers/revoke/0.1";

export const paymentsHref = "#/payments";

/** `PaymentApprover`: a device of the member's that approves their payments here. */
export interface PaymentApprover {
  approverDid: string;
  label?: string;
  enrolledAt: string;
  lastUsedAt?: string;
}

/** The member's payment approvers. Enrolling one is the wallet's (signed as the member), never this page's. */
export const listMyApprovers = () =>
  send<{ approvers: PaymentApprover[] }>(PAYMENTS_APPROVERS_LIST_TASK, {}).then((r) => r.approvers);

/** `window.vtaWallet.payments`, where the member's wallet offers it: the wallet
 *  enrols its own approver for this community, signed as the member after they
 *  approve with its gesture. The page never names the key. */
export interface WalletPayments {
  /** The device once bound, or `held`: the member's first device is bound on their
   *  word, a later one waits until a device they already have approves it
   *  (`enrol/finish` rule 7). Then show the `step-up` link built from
   *  `stepUpHandoff`, and call again with `resume: held.enrollmentId` once they have. */
  enrolApprover(p: { hostDid: string; member?: string; label?: string; resume?: string }): Promise<EnrolOutcome>;
}

/** A later device's enrolment, held by the community and kept by the wallet. */
export interface HeldEnrolment {
  enrollmentId: string;
  stepUpHandoff: { handle: string; expiresAt: string; show: string };
  heldUntil: string;
}

export type EnrolOutcome = PaymentApprover | { held: HeldEnrolment };

/** The held enrolment an outcome names, if it names one in the shape the wallet gives. */
export function heldOf(outcome: unknown): HeldEnrolment | null {
  const h = (outcome as { held?: Partial<HeldEnrolment> } | null)?.held;
  return h && typeof h.enrollmentId === "string" && typeof h.heldUntil === "string" && h.stepUpHandoff
    ? (h as HeldEnrolment)
    : null;
}

export function walletPayments(): WalletPayments | null {
  const w = (window as { vtaWallet?: { payments?: Partial<WalletPayments> } }).vtaWallet;
  const p = w?.payments;
  return p && typeof p.enrolApprover === "function" ? (p as WalletPayments) : null;
}

/** Remove one: a stop, so this page may do it. */
export const removeApprover = (approverDid: string) =>
  send<{ approver: PaymentApprover }>(PAYMENTS_APPROVERS_REVOKE_TASK, { approverDid });

/** `MemberCard`: a card as a member of one of its groups sees it. */
export interface MemberCard {
  cardId: string;
  label: string;
  brand?: string;
  lastFour?: string;
  status: string;
  groupId: string;
  notAfter: string;
  /** Whether a payment the member signs as themselves asks their device: the stricter
   *  of the card's and the group's setting (rule 11). Absent: it does not. */
  memberStepUp?: MemberStepUp;
}

export const listMyCards = () => send<{ cards: MemberCard[] }>(PAYMENTS_MINE_TASK, {}).then((r) => r.cards);

/** A card as a person reads it: brand and last four, never more. */
export function cardNumber(card: Pick<MemberCard, "brand" | "lastFour">): string {
  if (card.lastFour) return `${card.brand ?? "Card"} ···· ${card.lastFour}`;
  return "Not entered yet";
}

/** An amount in a currency's minor units. */
export interface Money {
  amount: number;
  currency: string;
}

/** A payment as the member sees it. */
export interface MemberPayment {
  reference: string;
  state: string;
  amount?: Money;
  seller?: { id: string; displayName?: string };
  reason?: string;
}

/** What one payment request names: the same request is the same payment. */
export interface PayRequest {
  cardId: string;
  groupId: string;
  reference: string;
  target: string;
  maxAmount: Money;
}

export const payWithCard = (request: PayRequest) =>
  send<{ payment: MemberPayment; next: string }>(PAYMENTS_PAY_TASK, request);

export const paymentStatus = (cardId: string, reference: string) =>
  send<{ payment: MemberPayment }>(PAYMENTS_STATUS_TASK, { cardId, reference });

/** A fresh reference for one payment: the member's own, never reused. */
export function newReference(): string {
  return `portal-${crypto.randomUUID()}`;
}

/** Whether `target` is something the community can pay: an HTTPS address or a DID. */
export function targetProblem(target: string): string | null {
  const t = target.trim();
  if (!/^(https:\/\/|did:)/.test(t) || t.length < 9 || t.length > 2048)
    return "Give the seller's https:// address for the item, or the seller's DID.";
  return null;
}

/** A payment's outcome in plain words. */
export function outcomeWords(payment: MemberPayment, next: string | undefined): string {
  if (payment.state === "captured" || next === "paid") return "Paid.";
  if (payment.state === "awaitingApproval") return "Not covered by your group's card: waiting for one of the card's administrators.";
  if (payment.reason === "overMaxAmount") return "Not paid: the seller asked more than your limit, or in another currency.";
  if (payment.reason === "overBudget") return "Not paid: your group's limits do not allow it.";
  if (payment.state === "denied" || payment.state === "failed" || next === "ended")
    return `Not paid${payment.reason ? ` (${payment.reason})` : ""}.`;
  return `In progress (${payment.state}). Check again in a moment.`;
}
