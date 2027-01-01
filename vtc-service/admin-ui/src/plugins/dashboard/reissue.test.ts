import { describe, expect, it } from "vitest";

import { reissueDetail, reissueValue, type Reissue } from "./reissue";

const run = (over: Partial<Reissue>): Reissue => ({
  startedAt: "2027-01-01T00:00:00Z",
  done: 0,
  open: 0,
  missing: 0,
  missingMembers: [],
  ...over,
});

describe("new member credentials", () => {
  it("says how many are still to go", () => {
    const r = run({ done: 3, open: 2 });
    expect(reissueValue(r)).toBe("2 to go");
    expect(reissueDetail(r)).toBe("3 done, 2 on their way");
  });

  it("is done once the run has ended with nobody missing", () => {
    expect(reissueValue(run({ done: 5, finishedAt: "2027-01-02T00:00:00Z" }))).toBe("All issued");
  });

  it("names who is missing and why, and counts those it does not name", () => {
    const r = run({
      done: 1,
      missing: 2,
      missingMembers: [{ did: "did:key:zA", reason: "revoked" }],
    });
    expect(reissueValue(r)).toBe("2 missing");
    expect(reissueDetail(r)).toBe(
      "1 done. Missing: did:key:zA (revoked, not issued again); and 1 more",
    );
  });
});
