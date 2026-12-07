// SEC-4254 VTI-B121: a regenerate whose revoke fails must say the old invite is
// still live, after retrying, rather than report a plain success.

import { describe, expect, it, vi } from "vitest";

import { REVOKE_ATTEMPTS, regenerateInvite } from "./invite-regenerate";

const pause = () => Promise.resolve();

describe("regenerateInvite", () => {
  it("mints first, then revokes the old invite", async () => {
    const order: string[] = [];
    const out = await regenerateInvite({
      oldJti: "old",
      create: async () => {
        order.push("create");
        return "fresh";
      },
      revoke: async (jti) => {
        order.push(`revoke:${jti}`);
      },
      pause,
    });
    expect(order).toEqual(["create", "revoke:old"]);
    expect(out).toEqual({ fresh: "fresh" });
  });

  it("retries a failed revoke and succeeds without a warning", async () => {
    const revoke = vi
      .fn<(jti: string) => Promise<void>>()
      .mockRejectedValueOnce(new Error("timeout"))
      .mockResolvedValueOnce(undefined);
    const out = await regenerateInvite({
      oldJti: "old",
      create: async () => "fresh",
      revoke,
      pause,
    });
    expect(revoke).toHaveBeenCalledTimes(2);
    expect(out.oldStillValid).toBeUndefined();
  });

  it("reports the old invite as still valid when every revoke fails", async () => {
    const revoke = vi
      .fn<(jti: string) => Promise<void>>()
      .mockRejectedValue(new Error("unreachable"));
    const out = await regenerateInvite({
      oldJti: "old",
      create: async () => "fresh",
      revoke,
      pause,
    });
    expect(revoke).toHaveBeenCalledTimes(REVOKE_ATTEMPTS);
    expect(out).toEqual({
      fresh: "fresh",
      oldStillValid: { jti: "old", error: "unreachable" },
    });
  });

  it("does not revoke anything when the mint fails", async () => {
    const revoke = vi.fn<(jti: string) => Promise<void>>();
    await expect(
      regenerateInvite({
        oldJti: "old",
        create: async () => {
          throw new Error("refused");
        },
        revoke,
        pause,
      }),
    ).rejects.toThrow("refused");
    expect(revoke).not.toHaveBeenCalled();
  });
});
