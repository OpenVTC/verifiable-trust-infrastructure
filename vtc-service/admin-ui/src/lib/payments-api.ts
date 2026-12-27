// Community payment cards — `payments/community/*/0.1`, the draft family under
// `trust-tasks.affinidi.com` a VTC serves when built with `payments`
// (docs/03-vtc/payments.md).
//
// The community's DID owns each card at its own VTA; administrators holding
// `vtc.payments.manage` (unqualified or `card:<cardId>`) govern it. A change
// that can start or widen spending (enrol, limits, opening to a group,
// unfreezing, deleting) takes the requester's gesture and then parks for the
// other approvers (a `ParkedAction`, shown as a success). A stop (freeze,
// closing a group) runs at once. Deciding a payment takes the decider's
// gesture, bound to that one decision.
//
// No card number appears anywhere here: a card is entered on the provider's
// page that enrolling answers, and shown by brand and last four digits.

import { postSignedRead, postSignedTrustTask } from "./api";
import { postSignedWithStepUp, type ConfirmGesture } from "./signed-act";
import { memberStepUpWire, type MemberStepUp } from "./member-step-up";

// Spelled out in full: the list-limit census and the VTC's console census match the literal.
export const PAYMENTS_TASK = {
  enrol: "https://trust-tasks.affinidi.com/spec/payments/community/cards/enrol/0.1",
  authorize: "https://trust-tasks.affinidi.com/spec/payments/community/cards/authorize/0.1",
  list: "https://trust-tasks.affinidi.com/spec/payments/community/cards/list/0.1",
  limits: "https://trust-tasks.affinidi.com/spec/payments/community/cards/limits/0.1",
  freeze: "https://trust-tasks.affinidi.com/spec/payments/community/cards/freeze/0.1",
  unfreeze: "https://trust-tasks.affinidi.com/spec/payments/community/cards/unfreeze/0.1",
  remove: "https://trust-tasks.affinidi.com/spec/payments/community/cards/delete/0.1",
  open: "https://trust-tasks.affinidi.com/spec/payments/community/groups/open/0.1",
  close: "https://trust-tasks.affinidi.com/spec/payments/community/groups/close/0.1",
  transactions: "https://trust-tasks.affinidi.com/spec/payments/community/transactions/list/0.1",
  decide: "https://trust-tasks.affinidi.com/spec/payments/community/approvals/decide/0.1",
} as const;

const TASK_DISCOVERY = "https://trusttasks.org/spec/trust-task-discovery/0.3";

/** Governs a card: unqualified for every card (and enrolling), or `card:<cardId>`. */
export const PAYMENTS_MANAGE = "vtc.payments.manage";

/** The query key every card read sits under. */
export const PAYMENTS_KEY = ["payments"] as const;

/** `WindowLimit`: what may be spent in one window. */
export interface WindowLimit {
  amount: number;
  count: number;
}

/** `Limits`: one currency's. Every limit is required — there is no unlimited. */
export interface LimitsLine {
  currency: string;
  perPayment: number;
  day: WindowLimit;
  week: WindowLimit;
  month: WindowLimit;
}

/** `Policy`: one line per currency; a currency with no line cannot be spent. */
export interface Policy {
  lines: LimitsLine[];
}

/** `SellerRule`. */
export type SellerRule = { kind: "anyVerified" } | { kind: "only"; sellers: string[] };

/** `CardGroup`: one group's use of a card. */
export interface CardGroup {
  groupId: string;
  mandateId: string;
  policy: Policy;
  sellers: SellerRule;
  notAfter: string;
  openedAt: string;
  /** Whether the group's members' own payments ask their device (rule 11). Absent: off. */
  memberStepUp?: MemberStepUp;
}

/** `CommunityCard`. */
export interface CommunityCard {
  cardId: string;
  label: string;
  brand?: string;
  lastFour?: string;
  status: string;
  policy: Policy;
  groups: CardGroup[];
  freeze?: { by: string; at: string; reason?: string };
  enrolledBy?: string;
  /** While `pending`, and only for the governor who enrolled it: the provider's page where
   *  they link the card. */
  ownerActionUrl?: string;
  /** Whether a member's own payments ask their device (rule 11). Absent: off. */
  memberStepUp?: MemberStepUp;
}

export interface Money {
  amount: number;
  currency: string;
}

/** `Payment`, as much of it as this page reads. */
export interface Payment {
  reference: string;
  state: string;
  requestedAt: string;
  updatedAt: string;
  target: string;
  amount?: Money;
  seller?: { id: string; displayName?: string; verified?: boolean };
  reason?: string;
}

/** `CommunityPayment`: the payment, and the member and group it was for. */
export interface CommunityPayment {
  payment: Payment;
  member: string;
  groupId: string;
  memberReference: string;
}

/** Whether this VTC serves community cards at all: only a build with `payments` does, and
 *  the console cannot tell that from anything but discovery. */
export async function fetchPaymentsServed(): Promise<boolean> {
  const res = await postSignedRead<{ supportedTypes?: unknown[] }>(TASK_DISCOVERY, {
    patterns: ["payments/community/*"],
  });
  return (res.supportedTypes ?? []).includes(PAYMENTS_TASK.list);
}

export async function listCards(): Promise<CommunityCard[]> {
  const res = await postSignedRead<{ cards: CommunityCard[] }>(PAYMENTS_TASK.list, {});
  return res.cards;
}

export interface CardAnswer {
  card: CommunityCard;
  ownerActionUrl?: string;
  credentialsRevoked?: number;
}

export function enrolCard(
  body: { label: string; railId: string; policy: Policy; redirectUri?: string },
  confirmGesture: ConfirmGesture,
): Promise<CardAnswer> {
  return postSignedWithStepUp<CardAnswer>(PAYMENTS_TASK.enrol, body, confirmGesture);
}

/** What a provider sent the governor's browser back with. The code is a credential while it
 *  lives: hold it in a local, send it, and let it go. */
export interface ReturnedAuthorization {
  state: string;
  code: string;
}

/** The one value of `name` in an address, or null when it is absent or given twice. */
function only(params: URLSearchParams, name: string): string | null {
  const all = params.getAll(name);
  return all.length === 1 ? all[0]! : null;
}

/**
 * Read the address of the page `ownerActionUrl` (the provider's) sent the browser on to: only
 * the return address that page was given, and only its own `state`. No message repeats a
 * value of the address.
 */
export function readReturnedAddress(address: string, ownerActionUrl: string): ReturnedAuthorization {
  let url: URL;
  try {
    url = new URL(address.trim());
  } catch {
    throw new Error("That is not an address. Copy the whole address of the page you were sent to.");
  }
  const page = new URL(ownerActionUrl).searchParams;
  const back = only(page, "redirect_uri");
  const own = back ? new URL(back) : null;
  if (!own || url.protocol !== "https:" || url.host !== own.host || url.pathname !== own.pathname) {
    throw new Error("That is not the page the provider sends you to after you approve. Copy that page's address.");
  }
  const state = only(url.searchParams, "state");
  if (!state || state !== only(page, "state")) {
    throw new Error("That address answers another link, or an older page of this one. Open the provider's page here again.");
  }
  if (url.searchParams.has("error")) {
    throw new Error("The provider did not link the account. Open its page again to retry.");
  }
  const code = only(url.searchParams, "code");
  if (!code) throw new Error("The address carries no code. Copy the whole address of the page you were sent to.");
  return { state, code };
}

/** Finish linking a card this administrator enrolled (`cards/authorize`): takes their gesture
 *  and never parks. A refusal is thrown without the document that was sent, which holds the
 *  code. */
export async function authorizeCard(
  cardId: string,
  { state, code }: ReturnedAuthorization,
  confirmGesture: ConfirmGesture,
): Promise<CardAnswer> {
  try {
    return await postSignedWithStepUp<CardAnswer>(PAYMENTS_TASK.authorize, { cardId, state, code }, confirmGesture);
  } catch (e) {
    if (e && typeof e === "object" && "document" in e) delete (e as { document?: unknown }).document;
    throw e;
  }
}

/** The card's limits, and — when given — its `memberStepUp`, which replaces the card's
 *  setting (`off` turns it off). Absent leaves the setting as it is. */
export function setLimits(
  cardId: string,
  policy: Policy,
  confirmGesture: ConfirmGesture,
  memberStepUp?: MemberStepUp,
): Promise<CardAnswer> {
  const body = memberStepUp ? { cardId, policy, memberStepUp: memberStepUpWire(memberStepUp) } : { cardId, policy };
  return postSignedWithStepUp<CardAnswer>(PAYMENTS_TASK.limits, body, confirmGesture);
}

export function freezeCard(cardId: string, reason?: string): Promise<CardAnswer> {
  return postSignedTrustTask<CardAnswer>(PAYMENTS_TASK.freeze, reason ? { cardId, reason } : { cardId });
}

export function unfreezeCard(cardId: string, confirmGesture: ConfirmGesture): Promise<CardAnswer> {
  return postSignedWithStepUp<CardAnswer>(PAYMENTS_TASK.unfreeze, { cardId }, confirmGesture);
}

export function deleteCard(cardId: string, confirmGesture: ConfirmGesture): Promise<CardAnswer> {
  return postSignedWithStepUp<CardAnswer>(PAYMENTS_TASK.remove, { cardId }, confirmGesture);
}

export function openToGroup(
  body: { cardId: string; groupId: string; policy: Policy; sellers: SellerRule; notAfter: string; memberStepUp?: MemberStepUp },
  confirmGesture: ConfirmGesture,
): Promise<CardAnswer> {
  // `off` is what absent means for an opening: sent only when it asks something.
  const { memberStepUp, ...rest } = body;
  const sent = memberStepUp && memberStepUp.mode !== "off" ? { ...rest, memberStepUp: memberStepUpWire(memberStepUp) } : rest;
  return postSignedWithStepUp<CardAnswer>(PAYMENTS_TASK.open, sent, confirmGesture);
}

export function closeToGroup(cardId: string, groupId: string): Promise<CardAnswer> {
  return postSignedTrustTask<CardAnswer>(PAYMENTS_TASK.close, { cardId, groupId });
}

/** Every payment on a card (or one group's), up to a bound. */
export async function listTransactions(cardId: string, groupId?: string): Promise<CommunityPayment[]> {
  const out: CommunityPayment[] = [];
  let cursor: string | undefined;
  for (let i = 0; i < 20; i++) {
    const page = await postSignedRead<{ payments: CommunityPayment[]; nextCursor?: string }>(
      PAYMENTS_TASK.transactions,
      { cardId, limit: 100, ...(groupId ? { groupId } : {}), ...(cursor ? { cursor } : {}) },
    );
    out.push(...page.payments);
    if (!page.nextCursor) break;
    cursor = page.nextCursor;
  }
  return out;
}

export function decidePayment(
  cardId: string,
  reference: string,
  decision: "approve" | "decline",
  confirmGesture: ConfirmGesture,
): Promise<{ payment: CommunityPayment }> {
  return postSignedWithStepUp<{ payment: CommunityPayment }>(
    PAYMENTS_TASK.decide,
    { cardId, reference, decision },
    confirmGesture,
  );
}

/** One currency's starting limits: a week five days' worth and a month twenty, as
 *  `cnm payments limits-init` writes them. Amounts in minor units. */
export function startingLimits(currency: string, perPayment: number, perDay: number, countPerDay: number): LimitsLine {
  return {
    currency: currency.toUpperCase(),
    perPayment,
    day: { amount: perDay, count: countPerDay },
    week: { amount: perDay * 5, count: countPerDay * 5 },
    month: { amount: perDay * 20, count: countPerDay * 20 },
  };
}

/** What is wrong with a limits line, or null. Mirrors the schema's bounds that a form can
 *  break: a three-letter code, whole non-negative amounts, a payment within a day. */
export function limitsProblem(line: LimitsLine): string | null {
  if (!/^[A-Z]{3}$/.test(line.currency)) return "The currency is a three-letter code, such as USD.";
  const whole = [line.perPayment, line.day.amount, line.day.count, line.week.amount, line.week.count, line.month.amount, line.month.count];
  if (whole.some((n) => !Number.isInteger(n) || n < 0)) return "Amounts and counts are whole numbers, not below zero.";
  if (line.perPayment > line.day.amount) return "One payment may not be more than a day allows.";
  if (line.day.amount > line.week.amount || line.week.amount > line.month.amount)
    return "A day may not allow more than a week, nor a week more than a month.";
  return null;
}

export { formatMoney } from "./money";

/** A card as a person reads it: brand and last four, never more. */
export function cardNumberLabel(card: Pick<CommunityCard, "brand" | "lastFour">): string {
  if (card.lastFour) return `${card.brand ?? "Card"} ···· ${card.lastFour}`;
  return "Not entered yet";
}

/** The declared refusals, in plain language. */
export function paymentsRefusalHint(code: string | undefined): string | null {
  switch (code) {
    case "payments:walletUnavailable":
      return "The community's VTA was not reached, or payments are not configured on this VTC. A freeze or a close still holds here; try again once the VTA answers.";
    case "payments:instrumentNotFound":
      return "No card you govern has this identifier.";
    case "payments:groupNotFound":
      return "No group of this community has this identifier.";
    case "payments:notApprovable":
      return "That payment is no longer waiting for a decision.";
    case "payments:cardDataRefused":
      return "The request carried what reads as a card number, so nothing was stored or sent. A card number is entered only on the provider's page.";
    case "payments:maxAmountRequired":
      return "This card asks the member's device for their payments, so a payment must name the most the member agrees to pay.";
    case "payments:authorizationRefused":
      return "The account was not linked, and that code cannot be used again. If the card is still waiting, open the provider's page here again.";
    case "payments:railUnavailable":
      return "The provider was not reached, and the code may be used up. If the card is still waiting, open the provider's page here again.";
    case "payments:redirectRequired":
      return "The community's VTA lists several return addresses for this rail. Ask its operator which one to use, and give it as the return address.";
    case "payments:redirectNotAllowed":
      return "The return address must equal one the VTA's operator listed for this rail, character for character. A rail that links no account takes none.";
    case "payments:walletRefused":
      return "The community's VTA refused the change; its reason is below.";
    default:
      return null;
  }
}
