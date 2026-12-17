import { describe, expect, it } from "vitest";

import { formatMoney, minorDigits, toMinor } from "./money";

describe("money in minor units", () => {
  it("follows each currency's decimal places", () => {
    expect(minorDigits("USD")).toBe(2);
    expect(minorDigits("JPY")).toBe(0);
    expect(minorDigits("KWD")).toBe(3);
    expect(toMinor("25", "USD")).toBe(2500);
    expect(toMinor("25.5", "USD")).toBe(2550);
    expect(toMinor("1000", "JPY")).toBe(1000);
    expect(toMinor("1.5", "JPY")).toBeNull();
    expect(toMinor("1.234", "KWD")).toBe(1234);
    expect(toMinor("0", "USD")).toBeNull();
    expect(toMinor("-1", "USD")).toBeNull();
    expect(toMinor("2.001", "USD")).toBeNull();
    expect(formatMoney(1000, "JPY")).toMatch(/1,000/);
  });
});
