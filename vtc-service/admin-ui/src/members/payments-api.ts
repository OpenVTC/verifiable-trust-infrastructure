// The member's side of community payment cards (`payments/community/mine/0.1`,
// docs/03-vtc/payments.md).
//
// The portal's key reads the cards open to the member's groups and nothing
// else: paying takes the member's own signature, from their own agent, so a
// sign-in key alone never spends (the portal's signing scope names `mine` only).

import { send } from "./directory-api";

// Spelled out in full: the VTC's console census matches the literal.
export const PAYMENTS_MINE_TASK = "https://trust-tasks.affinidi.com/spec/payments/community/mine/0.1";
/** What the member's agent sends to pay, named in the instructions. */
export const PAYMENTS_PAY_TASK = "https://trust-tasks.affinidi.com/spec/payments/community/pay/0.1";

export const paymentsHref = "#/payments";

/** `MemberCard`: a card as a member of one of its groups sees it. */
export interface MemberCard {
  cardId: string;
  label: string;
  brand?: string;
  lastFour?: string;
  status: string;
  groupId: string;
  notAfter: string;
}

export const listMyCards = () => send<{ cards: MemberCard[] }>(PAYMENTS_MINE_TASK, {}).then((r) => r.cards);

/** A card as a person reads it: brand and last four, never more. */
export function cardNumber(card: Pick<MemberCard, "brand" | "lastFour">): string {
  if (card.lastFour) return `${card.brand ?? "Card"} ···· ${card.lastFour}`;
  return "Not entered yet";
}
