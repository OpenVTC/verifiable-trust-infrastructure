import { describe, expect, it } from "vitest";
import { heldOf } from "./payments-api";

describe("heldOf", () => {
  const held = {
    enrollmentId: "enr_0f4c2a9b7d1e3a5c",
    stepUpHandoff: {
      handle: "AAECAwQFBgcICQoLDA0ODw",
      expiresAt: "2026-12-22T12:05:00Z",
      show: "https://trusttasks.org/spec/auth/step-up/requests/show/0.1",
    },
    heldUntil: "2026-12-22T12:15:00Z",
  };

  it("reads a held enrolment the wallet answered", () => {
    expect(heldOf({ held })).toEqual(held);
  });

  it("reads a bound device, or anything else, as not held", () => {
    expect(heldOf({ approverDid: "did:key:z6Mk", enrolledAt: "2026-12-22T12:00:00Z" })).toBeNull();
    expect(heldOf({ held: { enrollmentId: "enr_x" } })).toBeNull();
    expect(heldOf(null)).toBeNull();
  });
});
