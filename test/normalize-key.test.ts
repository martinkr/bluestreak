import { describe, expect, it } from "vitest";
import { normalizeKey } from "../src/normalize-key.js";

describe("normalizeKey", () => {
  it("lowercases ASCII letters and strips separators and symbols", () => {
    expect(normalizeKey("X-Auth_Token")).toBe("xauthtoken");
  });

  it("keeps digits and drops non-alphanumeric", () => {
    expect(normalizeKey("user_2fa!")).toBe("user2fa");
  });

  it("returns empty string when no alphanumerics", () => {
    expect(normalizeKey("___")).toBe("");
  });
});
