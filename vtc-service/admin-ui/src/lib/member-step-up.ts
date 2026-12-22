// `MemberStepUp` (payments CONVENTIONS rule 11): whether a payment a member signs with
// their own DID waits for one of the member's approval devices. Set by a governor on a
// card (`cards/limits`) or on a group's opening (`groups/open`); a member is shown the
// stricter of the two (`mine`). Pure, so the console and the member portal share it.

import { formatMoney } from "./money";

export interface MemberStepUp {
  mode: "off" | "always" | "above";
  /** Present exactly when `mode` is `above`, in minor units. */
  above?: { amount: number; currency: string };
}

/** The setting as a person reads it. Absent is off. */
export function memberStepUpLabel(m: MemberStepUp | undefined): string {
  if (!m || m.mode === "off") return "Not asked: a member paying as themselves needs no device";
  if (m.mode === "always") return "Asked for every payment a member makes as themselves";
  if (!m.above) return "Asked above an amount (none set)";
  return `Asked for payments over ${formatMoney(m.above.amount, m.above.currency)}`;
}

/** What is wrong with a setting a form built, or null: the rule the schema cannot state
 *  (an amount with exactly the `above` mode) and the amount's own bounds. */
export function memberStepUpProblem(m: MemberStepUp): string | null {
  if (m.mode !== "above") return m.above ? "An amount goes only with “above an amount”." : null;
  if (!m.above) return "Give the amount above which the member's device is asked.";
  if (!/^[A-Z]{3}$/.test(m.above.currency)) return "The currency is a three-letter code, such as USD.";
  if (!Number.isSafeInteger(m.above.amount) || m.above.amount < 0) return "The amount is a whole number of minor units, not below zero.";
  return null;
}

/** The setting as sent: `above` dropped unless the mode is `above`, so switching the
 *  form's mode never sends a stale amount. */
export function memberStepUpWire(m: MemberStepUp): MemberStepUp {
  return m.mode === "above" && m.above ? { mode: "above", above: m.above } : { mode: m.mode };
}
