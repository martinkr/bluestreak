import { describe, expect, it } from "vitest";
import {
  compilePolicy,
  redactLine,
  redactParsed,
  REDACTION_MASK,
  tryRedactLine,
} from "../src/index.js";

const minimalPolicy = compilePolicy({
  complianceProfiles: ["GDPR"],
  locales: ["en-en"],
});

describe("redactParsed", () => {
  it("redacts sensitive keys without stringify round-trip", () => {
    const input = { password: "x", level: "info" };
    const { value, changed } = redactParsed(input, minimalPolicy);
    expect(changed).toBe(true);
    expect((value as { password: string }).password).toBe(REDACTION_MASK);
    expect((value as { level: string }).level).toBe("info");
  });
});

describe("tryRedactLine", () => {
  it("returns original string when redactLine would throw", () => {
    const badPolicy = {
      ...minimalPolicy,
      exactKeySet: new Set<string>(),
      textFieldSet: new Set<string>(),
      patterns: [
        {
          get flags() {
            return "g";
          },
          get source() {
            return ".";
          },
          get global() {
            return true;
          },
          get unicode() {
            return false;
          },
          get sticky() {
            return false;
          },
          get lastIndex() {
            return 0;
          },
          set lastIndex(_: number) {
            throw new Error("forced replace failure");
          },
          exec: () => null,
          test: () => false,
          toString: () => "/./g",
        } as unknown as RegExp,
      ],
    } as typeof minimalPolicy;

    const line = JSON.stringify({ message: "hello" });
    const out = tryRedactLine(line, badPolicy);
    expect(out).toBe(line);
  });
});

describe("compilePolicy with extraKeywordLists", () => {
  it("merges tenant keys", () => {
    const policy = compilePolicy({
      complianceProfiles: [],
      locales: ["en-en"],
      extraKeywordLists: [["tenant_x"]],
    });
    const out = redactLine(JSON.stringify({ tenant_x: "secret" }), policy);
    expect(JSON.parse(out).tenant_x).toBe(REDACTION_MASK);
  });
});
