import { describe, expect, it } from "vitest";

import { disagreement, keysRepeat, partySaid, plain, rollParty, withholdsText, wording } from "./election-shown";

const COMMUNITY = "did:web:community.example";
const PARTY = "did:web:party.example";

const manifest = (memberOf = PARTY) => ({
  community: COMMUNITY,
  ballotBox: "did:web:box.example",
  revote: "replace",
  board: { visibility: "private", auditors: ["did:web:auditor.example"] },
  trustees: { threshold: 2, dids: ["did:a", "did:b"] },
  roll: { rule: "credential", memberOf },
  questions: [{ key: "q", text: "Who?", options: [{ key: "a", label: "Ann" }] }],
});
const said = {
  ballotBox: "did:web:box.example",
  revote: "replace",
  boardVisibility: "private",
  auditors: ["did:web:auditor.example"],
  trustees: { dids: ["did:a", "did:b"], threshold: 2 },
  rollCredential: { memberOf: PARTY, memberOfKind: "memberParty" },
};

describe("what the manifest states and what the community says (VTI-VOT-090)", () => {
  it("finds every member of a disclosure that the manifest contradicts", () => {
    expect(disagreement(manifest(), said)).toBeNull();
    expect(disagreement(manifest(), {})).toBeNull();
    expect(disagreement(manifest(), undefined)).not.toBeNull();
    for (const other of [
      { ballotBox: "did:web:other.example" },
      { revote: "refuse" },
      { boardVisibility: "public" },
      { auditors: [] },
      { trustees: { threshold: 1, dids: ["did:a", "did:b"] } },
      { rollCredential: { memberOf: COMMUNITY } },
      { rollCredential: { memberOf: PARTY, memberOfKind: "thisCommunity" } },
      { rollCredential: null },
    ]) {
      expect(disagreement(manifest(), { ...said, ...other }), JSON.stringify(other)).not.toBeNull();
    }
    expect(disagreement({ ...manifest(), roll: { rule: "members" } }, said)).not.toBeNull();
  });

  it("takes a roll's party from the manifest, and marks the rest as said", () => {
    expect(rollParty(manifest())).toBe(PARTY);
    expect(rollParty({ roll: { rule: "members" } })).toBeNull();
    expect(partySaid({ memberOfKind: "communityGroup", memberOfName: "Eng" })).toMatch(/is called .Eng. and is one of its groups/);
    expect(partySaid({ memberOfKind: "thisCommunity" })).toBe("");
  });

  it("knows a digest in place of a text, and never shows a key as the wording", () => {
    const m = manifest();
    expect(withholdsText(m)).toBe(false);
    expect(withholdsText({ ...m, titleDigest: "z" })).toBe(true);
    expect(withholdsText({ ...m, questions: [{ key: "q", options: [{ key: "a", labelDigest: "z" }] }] })).toBe(true);
    expect(wording("Yes", "yes")).toBe("Yes");
    expect(wording(undefined, "yes")).toBe("(no wording given; key yes)");
  });

  it("shows no character that hides or reorders the rest", () => {
    const m = { title: "A\u202eB\u200b\u001b[2J", questions: [{ text: "one\ntwo", optional: true, options: [] }], n: 3 };
    expect(plain(m)).toEqual({ title: "AB[2J", questions: [{ text: "one\ntwo", optional: true, options: [] }], n: 3 });
    expect(plain(undefined)).toBeUndefined();
    const blank = "\u007f\u009b\u00ad\u034f\u061c\u115f\u180e\u200b\u2028\u2066\u2800\u3164\ue000\ufe0f\ufeff\uffa0\ufff9\u{1d173}\u{e0041}\u{e0101}";
    for (const c of blank) expect(plain(`Y${c}es`), c.codePointAt(0)!.toString(16)).toBe("Yes");
    for (const t of ["O'Hara \"yes\"", "Zoe\u0308", "\u0939\u093f\u0928\u094d", "\u{1f600}"]) expect(plain(t)).toBe(t);
    expect(wording(plain("Yes\u061c\n \u00a0 No\u{e0020}"), "k")).toBe("Yes No");
  });

  it("takes no key that names two questions or two options", () => {
    const q = (...keys: string[]) => ({ key: "q", options: keys.map((key) => ({ key })) });
    expect(keysRepeat([q("yes", "no")])).toBe(false);
    expect(keysRepeat(undefined)).toBe(false);
    for (const of of [[q("yes", "yes")], [q("yes", "yes\u200b")], [q(""), q("a")], [q("a"), q("b")]]) expect(keysRepeat(of)).toBe(true);
  });
});
