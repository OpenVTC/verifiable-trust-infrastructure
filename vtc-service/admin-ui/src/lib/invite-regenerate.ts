// Regenerating an admin invite: mint the replacement, then revoke the old one.
//
// The order is deliberate — a failed mint leaves the working invite alone — but
// it means the revoke can fail after the replacement exists. Each invite has its
// own claim code, so an old invite that was not revoked is still claimable with
// the old code until it expires (SEC-4254 VTI-B121). So the revoke is retried,
// and a revoke that still fails is reported as the old invite being live, not
// folded into a success.

/** What a regenerate produced. */
export interface Regenerated<T> {
  fresh: T;
  /** Set when the old invite could not be revoked and is still claimable. */
  oldStillValid?: { jti: string; error: string };
}

/** How many times the old invite's revoke is attempted before giving up. */
export const REVOKE_ATTEMPTS = 3;

export async function regenerateInvite<T>(args: {
  oldJti: string;
  create: () => Promise<T>;
  revoke: (jti: string) => Promise<void>;
  /** Wait between revoke attempts; injectable for tests. */
  pause?: (ms: number) => Promise<void>;
}): Promise<Regenerated<T>> {
  const pause =
    args.pause ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms)));
  const fresh = await args.create();
  let last: unknown;
  for (let attempt = 1; attempt <= REVOKE_ATTEMPTS; attempt++) {
    try {
      await args.revoke(args.oldJti);
      return { fresh };
    } catch (err) {
      last = err;
      if (attempt < REVOKE_ATTEMPTS) await pause(500 * attempt);
    }
  }
  return {
    fresh,
    oldStillValid: {
      jti: args.oldJti,
      error: last instanceof Error ? last.message : String(last),
    },
  };
}
