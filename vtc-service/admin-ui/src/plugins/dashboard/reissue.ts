import type { components } from "@/lib/wire";

/** How far `vtc members reissue` is, after a key rotation. */
export type Reissue = components["schemas"]["MemberReissueProgress"];
type Reason = components["schemas"]["MemberReissueReason"];

/** While `vtc members reissue` was not run after a key rotation that needs it. */
export const REISSUE_DUE =
  "The VTC took over a rotated key, and others refuse the credentials its members hold. " +
  "Stop the VTC, run `vtc members reissue --yes`, and start it again.";

const WHY: Record<Reason, string> = {
  notIssued: "could not be issued; see the log",
  notReached: "not seen to arrive in 30 days",
  revoked: "revoked, not issued again",
  personhoodExpired: "personhood mark with no time left; the member must renew",
};

/** The dashboard row's value. */
export function reissueValue(r: Reissue): string {
  if (r.missing > 0) return `${r.missing} missing`;
  return r.finishedAt ? "All issued" : `${r.open} to go`;
}

/** The line under it: the counts, then who is missing and why. */
export function reissueDetail(r: Reissue): string {
  const counts = `${r.done} done${r.open > 0 ? `, ${r.open} on their way` : ""}`;
  if (r.missing === 0) return counts;
  const named = r.missingMembers.map((m) => `${m.did} (${WHY[m.reason]})`);
  const more = r.missing - named.length;
  return `${counts}. Missing: ${named.join("; ")}${more > 0 ? `; and ${more} more` : ""}`;
}
