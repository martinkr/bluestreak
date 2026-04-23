import { describe, expect, it } from "vitest";
import {
  getGeneralKeywords,
  getLocalizedProfileKeywords,
  getLocalePack,
  getLocalePackByTag,
  isLocaleTag,
  resolveLocaleTag,
  SUPPORTED_LOCALE_TAGS
} from "../src/locale/registry.js";

describe("resolveLocaleTag", () => {
  it.each([
    ["en-en", "en-en"],
    ["EN-EN", "en-en"],
    [" en-en ", "en-en"],
    ["en_en", "en-en"],
    ["de-de", "de-de"],
    ["es-es", "es-es"],
    ["fr-fr", "fr-fr"]
  ] as const)("maps %s to %s", (input, expected) => {
    expect(resolveLocaleTag(input)).toBe(expected);
  });

  it("returns undefined for short aliases", () => {
    expect(resolveLocaleTag("en")).toBeUndefined();
    expect(resolveLocaleTag("de")).toBeUndefined();
    expect(resolveLocaleTag("fr")).toBeUndefined();
    expect(resolveLocaleTag("en-us")).toBeUndefined();
    expect(resolveLocaleTag("en-gb")).toBeUndefined();
  });

  it("returns undefined for unknown locale", () => {
    expect(resolveLocaleTag("zz-ZZ")).toBeUndefined();
  });
});

describe("isLocaleTag", () => {
  it.each(["en-en", "de-de", "es-es", "fr-fr"] as const)("accepts %s", (tag) => {
    expect(isLocaleTag(tag)).toBe(true);
  });

  it("rejects aliases and unknown strings", () => {
    expect(isLocaleTag("en")).toBe(false);
    expect(isLocaleTag("de")).toBe(false);
    expect(isLocaleTag("")).toBe(false);
  });
});

describe("SUPPORTED_LOCALE_TAGS", () => {
  it("lists four canonical tags", () => {
    expect(SUPPORTED_LOCALE_TAGS).toEqual(["en-en", "de-de", "es-es", "fr-fr"]);
  });
});

describe("getLocalePackByTag", () => {
  it.each(["en-en", "de-de", "es-es", "fr-fr"] as const)("returns pack for %s", (tag) => {
    const pack = getLocalePackByTag(tag);
    expect(pack.generalKeywords).toBeDefined();
    expect(pack.profileKeywords.GDPR).toBeDefined();
  });

  it.each(["en-en", "de-de", "es-es", "fr-fr"] as const)("exposes patterns array for %s", (tag) => {
    const pack = getLocalePackByTag(tag);
    expect(Array.isArray(pack.patterns)).toBe(true);
    // Built-in packs ship with patterns commented out — empty by default.
    expect(pack.patterns.length).toBe(0);
  });
});

describe("getLocalePack", () => {
  it("returns undefined for unknown input", () => {
    expect(getLocalePack("unknown")).toBeUndefined();
  });

  it("returns pack for resolved locale", () => {
    expect(getLocalePack("de-de")?.generalKeywords).toContain("passwort");
  });
});

describe("getGeneralKeywords", () => {
  it("returns empty array for unknown locale", () => {
    expect(getGeneralKeywords("bad")).toEqual([]);
  });

  it("returns en-en general list", () => {
    expect(getGeneralKeywords("en-en")).toContain("password");
  });
});

describe("getLocalizedProfileKeywords", () => {
  it("returns empty for unknown locale", () => {
    expect(getLocalizedProfileKeywords("xx", "GDPR")).toEqual([]);
  });

  it("returns GDPR German extras for de-de", () => {
    expect(getLocalizedProfileKeywords("de-de", "GDPR")).toContain("vorname");
  });

  it("returns HIPAA Spanish extras for es-es", () => {
    expect(getLocalizedProfileKeywords("es-es", "HIPAA")).toContain("paciente");
  });
});
