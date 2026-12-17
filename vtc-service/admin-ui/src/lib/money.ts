// Amounts in a currency's minor units (cents for USD), as the `payments/*` family
// carries them: never a float on the wire. Pure, so the console and the member
// portal share it.

/** How many decimal places `currency` has (2 for USD, 0 for JPY, 3 for KWD). */
export function minorDigits(currency: string): number {
  try {
    return new Intl.NumberFormat("en", { style: "currency", currency }).resolvedOptions().maximumFractionDigits ?? 2;
  } catch {
    return 2;
  }
}

/** `text` (major units, as a person types it) in minor units, or null when it is not
 *  a positive amount with at most the currency's decimal places. */
export function toMinor(text: string, currency: string): number | null {
  const digits = minorDigits(currency);
  const t = text.trim();
  const m = /^(\d+)(?:\.(\d+))?$/.exec(t);
  if (!m || (m[2] ?? "").length > digits) return null;
  const minor = Number(m[1]) * 10 ** digits + Number((m[2] ?? "").padEnd(digits, "0") || "0");
  return Number.isSafeInteger(minor) && minor > 0 ? minor : null;
}

/** An amount in minor units, for reading. */
export function formatMoney(minor: number, currency: string): string {
  const digits = minorDigits(currency);
  const major = minor / 10 ** digits;
  try {
    return new Intl.NumberFormat(undefined, { style: "currency", currency }).format(major);
  } catch {
    return `${major.toFixed(digits)} ${currency}`;
  }
}
