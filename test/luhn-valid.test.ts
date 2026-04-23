import { describe, expect, it } from "vitest";
import { luhnValid } from "../src/redact-tree.js";

describe("luhnValid", () => {
  it("accepts known-valid test PANs", () => {
    expect(luhnValid("4242424242424242")).toBe(true);
    expect(luhnValid("4532015112830366")).toBe(true);
  });

  it("accepts valid PANs at minimum length boundary (12 digits)", () => {
    expect(luhnValid("400000000002")).toBe(true);
  });

  it("accepts valid PANs at maximum length boundary (19 digits)", () => {
    expect(luhnValid("4000000000000000006")).toBe(true);
  });

  it("rejects invalid checksum", () => {
    expect(luhnValid("4242424242424243")).toBe(false);
  });

  it("hits doubled-digit compress branch (sum digit > 9 after doubling)", () => {
    expect(luhnValid("79927398713")).toBe(true);
  });
});
