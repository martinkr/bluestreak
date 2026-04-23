import { describe, expect, it } from "vitest";
import { REDACTION_MASK, redactRawHighRisk } from "../src/redact-tree.js";
import { GITHUB_PAT_PATTERN } from "../src/service-patterns.js";
import { buildCardCandidatePattern } from "../src/compose-keyword-set.js";

const PAN_PATTERN = buildCardCandidatePattern(" -._");

describe("redactRawHighRisk", () => {
  it("does not redact anything when no patterns and no cardCandidatePattern are configured", () => {
    const out = redactRawHighRisk("0 ghp_abcdefghijklmnopqrstuvwxyzabcdefghij");
    expect(out).toBe("0 ghp_abcdefghijklmnopqrstuvwxyzabcdefghij");
  });

  it("redacts github PAT when GITHUB_PAT_PATTERN is passed", () => {
    const out = redactRawHighRisk("0 ghp_abcdefghijklmnopqrstuvwxyzabcdefghij", null, undefined, [GITHUB_PAT_PATTERN]);
    expect(out).toContain(REDACTION_MASK);
    expect(out.includes("ghp_")).toBe(false);
  });

  it("does not replace digit spans longer than 19 digits (PAN window)", () => {
    const longPan = `4242424242424242424242424242424242424242`;
    const out = redactRawHighRisk(`digits ${longPan}`, PAN_PATTERN);
    expect(out).toContain("4242");
  });

  it("leaves digit spans with more than 19 digits as candidate (no PAN replace)", () => {
    const pan20 = "42424242424242424242";
    const out = redactRawHighRisk(`x ${pan20}`, PAN_PATTERN);
    expect(out).toContain("4242");
  });

  it("leaves digit spans with fewer than 12 digits as candidate (no PAN replace)", () => {
    const out = redactRawHighRisk("x 12345678901", PAN_PATTERN);
    expect(out).toBe("x 12345678901");
  });

  it("PAN replace callback skips when extracted digits exceed 19", () => {
    const out = redactRawHighRisk(`d ${"4".repeat(22)}`, PAN_PATTERN);
    expect(out.length).toBeGreaterThan(10);
    expect(out).toContain("4");
  });
});
