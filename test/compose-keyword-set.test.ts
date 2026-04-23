import { describe, expect, it } from "vitest";
import { composeKeywordSet } from "../src/compose-keyword-set.js";
import { compileRecommendedPolicy, redactLine } from "../src/index.js";
import { RECOMMENDED_BASELINE_CUSTOM_PATTERNS } from "../src/recommended-baseline.js";
import type { LocaleKeywordPack } from "../src/locale/locale-pack.js";

const SCAN = ["message", "log"] as const;
const MAX = 4096;

describe("composeKeywordSet validation", () => {
  it("throws when locales is empty", () => {
    expect(() =>
      composeKeywordSet({
        locales: [],
        scanTextFields: [...SCAN],
        maxFieldScanLength: MAX
      })
    ).toThrow(/locale source is required/i);
  });

  it("throws when locales is undefined", () => {
    expect(() =>
      composeKeywordSet({
        locales: undefined as unknown as string[],
        scanTextFields: [...SCAN],
        maxFieldScanLength: MAX
      })
    ).toThrow(/locale source is required/i);
  });

  it("uses logging defaults when scanTextFields and maxFieldScanLength are omitted", () => {
    const parts = composeKeywordSet({
      locales: ["en-en"],
    });
    expect(parts.textFieldSet.has("message")).toBe(true);
    expect(parts.textFieldSet.has("body")).toBe(true);
    expect(parts.maxFieldScanLength).toBe(4096);
  });

  it("uses strict preset defaults when preset is strict and scan options omitted", () => {
    const parts = composeKeywordSet({
      preset: "strict",
      locales: ["en-en"],
    });
    expect(parts.maxFieldScanLength).toBe(2048);
    expect(parts.textFieldSet.has("message")).toBe(true);
    expect(parts.textFieldSet.has("body")).toBe(false);
  });

  it("throws when maxFieldScanLength is zero", () => {
    expect(() =>
      composeKeywordSet({
        locales: ["en-en"],
        scanTextFields: [...SCAN],
        maxFieldScanLength: 0
      })
    ).toThrow(/maxFieldScanLength/i);
  });

  it("throws when scanTextFields is explicitly empty", () => {
    expect(() =>
      composeKeywordSet({
        locales: ["en-en"],
        scanTextFields: [],
        maxFieldScanLength: MAX
      })
    ).toThrow(/scanTextFields/i);
  });

  it("omits compliance profiles when omitted", () => {
    const parts = composeKeywordSet({
      locales: ["en-en"],
      scanTextFields: [...SCAN],
      maxFieldScanLength: MAX
    });
    expect(parts.exactKeySet.has("password")).toBe(true);
    expect(parts.exactKeySet.has("fullname")).toBe(false);
  });

  it("merges extraKeywordLists", () => {
    const parts = composeKeywordSet({
      locales: ["en-en"],
      extraKeywordLists: [["acme_custom_field"], ["other_secret"]],
      scanTextFields: [...SCAN],
      maxFieldScanLength: MAX
    });
    expect(parts.exactKeySet.has("acmecustomfield")).toBe(true);
    expect(parts.exactKeySet.has("othersecret")).toBe(true);
  });

  it("merges all locale tags in one call", () => {
    const parts = composeKeywordSet({
      complianceProfiles: ["GDPR"],
      locales: ["en-en", "de-de", "es-es", "fr-fr"],
      scanTextFields: [...SCAN],
      maxFieldScanLength: MAX
    });
    expect(parts.exactKeySet.has("password")).toBe(true);
    expect(parts.exactKeySet.has("passwort")).toBe(true);
    expect(parts.exactKeySet.has("contrasena")).toBe(true);
    expect(parts.exactKeySet.has("motdepasse")).toBe(true);
    expect(parts.exactKeySet.has("vorname")).toBe(true);
    expect(parts.exactKeySet.has("nombre")).toBe(true);
    expect(parts.exactKeySet.has("prenom")).toBe(true);
  });

  it('expands complianceProfiles ["*"] to all profile buckets', () => {
    const parts = composeKeywordSet({
      complianceProfiles: ["*"],
      locales: ["en-en"],
      scanTextFields: [...SCAN],
      maxFieldScanLength: MAX
    });
    expect(parts.exactKeySet.has("fullname")).toBe(true); // GDPR
    expect(parts.exactKeySet.has("diagnosis")).toBe(true); // HIPAA
    expect(parts.exactKeySet.has("pan")).toBe(true); // PCI_DSS
    expect(parts.exactKeySet.has("userid")).toBe(true); // SOC2
  });

  it("rejects wildcard and deep-glob path syntax", () => {
    expect(() =>
      composeKeywordSet({
        locales: ["en-en"],
        redactPaths: ["a.*.token"],
        scanTextFields: [...SCAN],
        maxFieldScanLength: MAX
      })
    ).toThrow(/wildcard/i);
    expect(() =>
      composeKeywordSet({
        locales: ["en-en"],
        excludePaths: ["**.session.id"],
        scanTextFields: [...SCAN],
        maxFieldScanLength: MAX
      })
    ).toThrow(/deep wildcards/i);
  });

  it("aggregates multiple invalid exact paths in one error", () => {
    try {
      composeKeywordSet({
        locales: ["en-en"],
        redactPaths: ["a.*.x", "ok.path"],
        excludePaths: ["**.y"],
        scanTextFields: [...SCAN],
        maxFieldScanLength: MAX
      });
      expect.fail("expected throw");
    } catch (error) {
      expect(error).toBeInstanceOf(Error);
      const message = (error as Error).message;
      expect(message).toMatch(/Invalid exact path/);
      expect(message).toMatch(/redactPaths/);
      expect(message).toMatch(/excludePaths/);
    }
  });
});

describe("custom LocaleKeywordPack in locales", () => {
  const customPack: LocaleKeywordPack = {
    generalKeywords: ["vault_token", "internal_secret"],
    profileKeywords: {
      GDPR: ["customer_ref"],
      HIPAA: [],
      PCI_DSS: [],
      SOC2: []
    },
    patterns: [/\bVLT-[A-Z0-9]{8}\b/g]
  };

  it("accepts a custom pack as the sole locale source", () => {
    const parts = composeKeywordSet({
      locales: [customPack],
      scanTextFields: [...SCAN],
      maxFieldScanLength: MAX
    });
    expect(parts.exactKeySet.has("vaulttoken")).toBe(true);
    expect(parts.exactKeySet.has("internalsecret")).toBe(true);
    // Built-in English keywords not present — custom pack only
    expect(parts.exactKeySet.has("password")).toBe(false);
  });

  it("merges custom pack keywords for the requested compliance profiles", () => {
    const parts = composeKeywordSet({
      locales: [customPack],
      complianceProfiles: ["GDPR"],
      scanTextFields: [...SCAN],
      maxFieldScanLength: MAX
    });
    expect(parts.exactKeySet.has("customerref")).toBe(true);
  });

  it("merges custom pack alongside built-in locale tag", () => {
    const parts = composeKeywordSet({
      locales: ["en-en", customPack],
      scanTextFields: [...SCAN],
      maxFieldScanLength: MAX
    });
    expect(parts.exactKeySet.has("password")).toBe(true);      // from en-en
    expect(parts.exactKeySet.has("vaulttoken")).toBe(true);    // from custom pack
  });

  it("includes pack patterns in compiled patterns", () => {
    const parts = composeKeywordSet({
      locales: [customPack],
      scanTextFields: [...SCAN],
      maxFieldScanLength: MAX
    });
    expect(parts.patterns.length).toBe(1);
    expect(parts.patterns[0].source).toBe("\\bVLT-[A-Z0-9]{8}\\b");
  });

  it("merges pack patterns with customPatterns", () => {
    const parts = composeKeywordSet({
      locales: [customPack],
      customPatterns: [/\bINT-\d{6}\b/g],
      scanTextFields: [...SCAN],
      maxFieldScanLength: MAX
    });
    expect(parts.patterns.length).toBe(2);
  });
});

describe("preset: recommended", () => {
  it("defaults locales, compliance profiles, and baseline patterns when omitted", () => {
    const parts = composeKeywordSet({ preset: "recommended" });
    expect(parts.exactKeySet.has("password")).toBe(true);
    expect(parts.patterns.length).toBe(RECOMMENDED_BASELINE_CUSTOM_PATTERNS.length);
  });

  it("compileRecommendedPolicy matches composeKeywordSet with preset recommended", () => {
    const a = compileRecommendedPolicy();
    const b = composeKeywordSet({ preset: "recommended" });
    expect(a.patterns.length).toBe(b.patterns.length);
    expect(a.exactKeySet.has("password")).toBe(b.exactKeySet.has("password"));
  });

  it("redacts email in message via baseline patterns", () => {
    const policy = compileRecommendedPolicy();
    const out = redactLine(
      JSON.stringify({ message: "reach user@example.com please", level: "info" }),
      policy,
    );
    expect(out).not.toContain("user@example.com");
    expect(out).toContain("[**REDACTED**]");
  });

  it("customPatterns: [] disables baseline protocol patterns", () => {
    const parts = composeKeywordSet({
      preset: "recommended",
      customPatterns: [],
    });
    expect(parts.patterns.length).toBe(0);
  });

  it("prepends baseline patterns when customPatterns are provided", () => {
    const parts = composeKeywordSet({
      preset: "recommended",
      customPatterns: [/\bFOO-\d+\b/g],
    });
    expect(parts.patterns.length).toBe(RECOMMENDED_BASELINE_CUSTOM_PATTERNS.length + 1);
  });
});
