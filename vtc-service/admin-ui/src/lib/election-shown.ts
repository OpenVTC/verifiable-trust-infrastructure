// What an election's manifest states, and what only the community says of it (VTI-VOT-090).
//
// The digest a ticket and a ballot are bound to covers the manifest, not the `disclosure` beside
// it: whatever both state is shown from the manifest, and an answer in which they differ is
// refused. Who runs the ballot box, and what the community calls the party a roll names, are shown
// as the community's own statement. `vtc-client`'s `election_disclosure` is
// the same rule for the command line.

import { jcsCanonicalize } from "./jcs";

type Json = Record<string, unknown>;

/** Whether `v` carries a digest in place of a text, as a manifest's projection does: any member
 *  whose name ends in `Digest`. The two have the same digest (VTI-VOT-014), so only the texts
 *  themselves say what a voter is asked. */
export function withholdsText(v: unknown): boolean {
  if (Array.isArray(v)) return v.some(withholdsText);
  if (!v || typeof v !== "object") return false;
  return Object.entries(v).some(([name, m]) => name.endsWith("Digest") || withholdsText(m));
}

/** The wording of a question or an option. Where there is none its key is named as a key, never
 *  shown as if it were the wording. */
export function wording(text: string | undefined, key: string): string {
  return text?.replace(/\s+/g, " ").trim() || `(no wording given; key ${key})`;
}

// What shows nothing, looks blank, or changes the order text is read in, by Unicode property: controls,
// format, private and unassigned characters (`\p{C}`), line separators, whatever Unicode says to ignore
// when it cannot be shown, and the blank symbols. Not tab and newline, which are white space.
const HIDDEN = /(?![\t\n])[\p{C}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}\u2800\u{1d159}]/gu;

/** `v` with every string in it free of the characters that could hide or reorder what is shown. For
 *  display only: take it once a digest over `v` has been checked. */
export function plain<T>(v: T): T {
  if (typeof v === "string") return v.replace(HIDDEN, "") as T;
  if (Array.isArray(v)) return v.map(plain) as T;
  if (!v || typeof v !== "object") return v;
  return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, plain(x)])) as T;
}

/** Whether a question's or an option's key names two of them, or cannot be shown as it is: an
 *  answer says no more than the key, so nobody could tell which one it stands for. */
export function keysRepeat(questions: { key: string; options?: { key: string }[] }[] | undefined): boolean {
  const repeat = (of: { key: string }[]) =>
    new Set(of.map((o) => o.key)).size !== of.length || of.some((o) => !o.key || plain(o.key) !== o.key);
  const all = questions ?? [];
  return repeat(all) || all.some((q) => repeat(q.options ?? []));
}

/** What `disclosure` says that `manifest` contradicts, or `null`. */
export function disagreement(manifest: Json, disclosure: Json | undefined): string | null {
  if (!disclosure) return "how it is run";
  const board = (manifest.board ?? {}) as Json;
  const stated: [string, unknown, string][] = [
    ["ballotBox", manifest.ballotBox, "which ballot box it uses"],
    ["revote", manifest.revote, "whether a vote can be changed"],
    ["boardVisibility", board.visibility, "who reads its board"],
    ["auditors", board.auditors, "who its auditors are"],
    ["trustees", manifest.trustees, "who its trustees are"],
  ];
  for (const [member, fact, what] of stated) {
    const said = disclosure[member];
    if (said !== undefined && (fact === undefined || jcsCanonicalize(said) !== jcsCanonicalize(fact))) return what;
  }
  const said = disclosure.rollCredential as Json | undefined;
  if (said !== undefined) {
    const party = rollParty(manifest);
    const itself = said?.memberOfKind === "thisCommunity";
    if (
      party === null ||
      said?.memberOf !== party ||
      (said.memberOfKind !== undefined && itself !== (party === manifest.community))
    ) {
      return "whose membership credential counts";
    }
  }
  return null;
}

/** The DID whose membership credential admits a voter, under a credential roll; else `null`. */
export function rollParty(manifest: Json): string | null {
  const roll = manifest.roll as Json | undefined;
  return roll?.rule === "credential" && typeof roll.memberOf === "string" ? roll.memberOf : null;
}

/** What the community calls a party that is not itself, as its own word; "" where it says
 *  nothing. */
export function partySaid(said?: { memberOfKind?: string; memberOfName?: string }): string {
  const says = [
    said?.memberOfName?.trim() ? `is called \u201c${said.memberOfName}\u201d` : "",
    said?.memberOfKind === "communityGroup" ? "is one of its groups" : "",
    said?.memberOfKind === "memberParty" ? "is itself a member of it" : "",
  ].filter(Boolean);
  return says.join(" and ");
}
