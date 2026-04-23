import { describe, expect, it } from "vitest";
import { shouldRedactPanDigits } from "../src/redact-tree.js";

describe("shouldRedactPanDigits", () => {
  it("rejects when fewer than 12 digits", () => {
    expect(shouldRedactPanDigits("12345678901")).toBe(false);
  });

  it("rejects when more than 19 digits", () => {
    expect(shouldRedactPanDigits("4".repeat(22))).toBe(false);
  });

  it("rejects when Luhn fails", () => {
    expect(shouldRedactPanDigits("4242424242424243")).toBe(false);
  });

  it("accepts valid PAN digit strings", () => {
    expect(shouldRedactPanDigits("4242424242424242")).toBe(true);
  });

  it("accepts valid PAN at minimum length boundary (12 digits)", () => {
    expect(shouldRedactPanDigits("400000000002")).toBe(true);
  });

  it("accepts valid PAN at maximum length boundary (19 digits)", () => {
    expect(shouldRedactPanDigits("4000000000000000006")).toBe(true);
  });

  it("rejects exactly 11 digits (one below minimum)", () => {
    expect(shouldRedactPanDigits("12345678901")).toBe(false);
  });

  it("rejects exactly 20 digits (one above maximum)", () => {
    expect(shouldRedactPanDigits("40000000000000000060")).toBe(false);
  });
});
