import { describe, expect, it } from "vitest";
import { memberStepUpLabel, memberStepUpProblem, memberStepUpWire } from "./member-step-up";

describe("memberStepUp", () => {
  it("reads absent and off alike", () => {
    expect(memberStepUpLabel(undefined)).toBe(memberStepUpLabel({ mode: "off" }));
  });

  it("names the amount it asks above", () => {
    expect(memberStepUpLabel({ mode: "above", above: { amount: 2_500, currency: "USD" } })).toContain("25");
  });

  it("refuses what the community would refuse as malformed", () => {
    expect(memberStepUpProblem({ mode: "above" })).not.toBeNull();
    expect(memberStepUpProblem({ mode: "always", above: { amount: 1, currency: "USD" } })).not.toBeNull();
    expect(memberStepUpProblem({ mode: "above", above: { amount: 1.5, currency: "USD" } })).not.toBeNull();
    expect(memberStepUpProblem({ mode: "above", above: { amount: 100, currency: "usd" } })).not.toBeNull();
    expect(memberStepUpProblem({ mode: "above", above: { amount: 100, currency: "USD" } })).toBeNull();
    expect(memberStepUpProblem({ mode: "off" })).toBeNull();
  });

  it("never sends an amount the mode does not use", () => {
    expect(memberStepUpWire({ mode: "always", above: { amount: 1, currency: "USD" } })).toEqual({ mode: "always" });
    expect(memberStepUpWire({ mode: "above", above: { amount: 1, currency: "USD" } })).toEqual({
      mode: "above",
      above: { amount: 1, currency: "USD" },
    });
  });
});
