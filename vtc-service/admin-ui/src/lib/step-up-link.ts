// The `step-up` link a refused party shows the subject (VTI-LNK-125 – 131): pure,
// with no imports, so the member portal builds the same link as the console
// without the console's API client. Byte for byte what `vtc_client::step_up::link`
// builds.

/** The task a hand-off names (`auth/step-up/requests/show/0.1`'s
 *  `$defs.Handoff`); a hand-off naming anything else is not passed on. */
export const STEP_UP_REQUESTS_SHOW = "https://trusttasks.org/spec/auth/step-up/requests/show/0.1";
/** The host of VTI's registered flows (`vtc-client`'s `LINK_HOST`). */
export const STEP_UP_LINK_HOST = "link.trustoverip.org";
/** The `step-up` flow, in the path form its own host takes (VTI-LNK-042). */
export const STEP_UP_FLOW = "/vti/flow/step-up/0.1";
/** The longest a `step-up` link may live past its making (VTI-LNK-125). */
const MAX_LINK_LIFE_SECS = 300;

/** A refusal's `details.stepUpHandoff`: a handle the subject's own wallet
 *  reads the pending step-up by (VTI-LNK-125 – 131). */
export interface StepUpHandoff {
  handle: string;
  expiresAt: string;
  show: string;
}

/** The hand-off a refusal carries, when it carries one this console can pass
 *  on — the same test as `vtc_client::step_up::handoff_of`. */
export function stepUpHandoffOf(err: unknown): StepUpHandoff | null {
  if (!err || typeof err !== "object") return null;
  const details = (err as { details?: unknown }).details;
  if (!details || typeof details !== "object") return null;
  const h = (details as { stepUpHandoff?: unknown }).stepUpHandoff;
  if (!h || typeof h !== "object") return null;
  const r = h as Record<string, unknown>;
  return r.show === STEP_UP_REQUESTS_SHOW &&
    typeof r.handle === "string" &&
    typeof r.expiresAt === "string"
    ? { handle: r.handle, expiresAt: r.expiresAt, show: r.show }
    : null;
}

/** A `step-up` link, and the instant (epoch seconds) it stops working. */
export interface StepUpLink {
  link: string;
  expiresAt: number;
}

/** Percent-encode `&`, `=`, `#` and `%`, and nothing else (trigger-link
 *  contract C1, as `members/oob`'s `encodeFrom`). */
function encodeFrom(did: string): string {
  return did.replace(/[&=#%]/g, (c) => "%" + c.charCodeAt(0).toString(16).toUpperCase());
}

/**
 * The `step-up` link for `handoff`, whose contact is `communityDid` — the
 * community the refused operation went to (VTI-LNK-127). `_exp` is the
 * hand-off's own expiry and never more than 300 seconds after `now`
 * (VTI-LNK-125). `null` for a hand-off with no usable handle or expiry, or one
 * already expired. Byte for byte what `vtc_client::step_up::link` builds.
 */
export function stepUpLink(
  communityDid: string,
  handoff: StepUpHandoff,
  now: number = Math.floor(Date.now() / 1000),
): StepUpLink | null {
  const { handle } = handoff;
  if (handle.length < 22 || handle.length > 86 || !/^[A-Za-z0-9_-]+$/.test(handle)) return null;
  const handoffExp = Date.parse(handoff.expiresAt);
  if (Number.isNaN(handoffExp)) return null;
  const expiresAt = Math.min(Math.floor(handoffExp / 1000), now + MAX_LINK_LIFE_SECS);
  if (expiresAt <= now) return null;
  return {
    link:
      `https://${STEP_UP_LINK_HOST}/t#_from=${encodeFrom(communityDid)}` +
      `&_id=${handle}&_exp=${expiresAt}&_type=${STEP_UP_FLOW}`,
    expiresAt,
  };
}
