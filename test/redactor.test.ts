import { describe, expect, it } from "vitest";
import {
  AUTH_HEADER_PATTERN,
  BEARER_TOKEN_PATTERN,
  compilePolicy,
  composeKeywordSet,
  redactLine,
  REDACTION_MASK
} from "../src/index.js";

const SCAN_TEXT_FIELDS = [
  "log",
  "message",
  "msg",
  "error",
  "stack",
  "details",
  "description",
  "body"
] as const;

const MAX_SCAN = 4096;

describe("composeKeywordSet", () => {
  it("throws when locales is empty", () => {
    expect(() =>
      composeKeywordSet({
        complianceProfiles: ["GDPR"],
        locales: [],
        scanTextFields: [...SCAN_TEXT_FIELDS],
        maxFieldScanLength: MAX_SCAN
      })
    ).toThrow(/locale source is required/i);
  });

  it("throws when a locale cannot be resolved", () => {
    expect(() =>
      composeKeywordSet({
        locales: ["xx-YY"],
        scanTextFields: [...SCAN_TEXT_FIELDS],
        maxFieldScanLength: MAX_SCAN
      })
    ).toThrow(/Unknown locale/i);
  });

  it("throws when scanTextFields is empty", () => {
    expect(() =>
      composeKeywordSet({
        locales: ["en-en"],
        scanTextFields: [],
        maxFieldScanLength: MAX_SCAN
      })
    ).toThrow(/scanTextFields/i);
  });

  it("merges profiles and locales without en-en general keys when en-en omitted", () => {
    const parts = composeKeywordSet({
      complianceProfiles: ["GDPR"],
      locales: ["de-de", "es-es"],
      extraKeywordLists: [["tenant_custom_secret"]],
      scanTextFields: [...SCAN_TEXT_FIELDS],
      maxFieldScanLength: MAX_SCAN
    });

    expect(parts.exactKeySet.has("nachname")).toBe(true);   // German GDPR
    expect(parts.exactKeySet.has("passwort")).toBe(true);   // German general
    expect(parts.exactKeySet.has("apellido")).toBe(true);   // Spanish GDPR
    expect(parts.exactKeySet.has("contrasena")).toBe(true); // Spanish general
    expect(parts.exactKeySet.has("tenantcustomsecret")).toBe(true);
    expect(parts.exactKeySet.has("password")).toBe(false);  // English — not loaded
  });
});

describe("compilePolicy", () => {
  it("merges compliance profiles and en-en general keywords", () => {
    const policy = compilePolicy({
      complianceProfiles: ["GDPR", "PCI_DSS"],
      locales: ["en-en"],
      scanTextFields: [...SCAN_TEXT_FIELDS],
      maxFieldScanLength: MAX_SCAN
    });

    expect(policy.exactKeySet.has("password")).toBe(true);
    expect(policy.exactKeySet.has("pan")).toBe(true);
    expect(policy.exactKeySet.has("fullname")).toBe(true);
  });

  it("merges french locale only without english general pack", () => {
    const policy = compilePolicy({
      complianceProfiles: [],
      locales: ["fr-fr"],
      scanTextFields: [...SCAN_TEXT_FIELDS],
      maxFieldScanLength: MAX_SCAN
    });

    expect(policy.exactKeySet.has("motdepasse")).toBe(true);
    expect(policy.exactKeySet.has("password")).toBe(false);
  });
});

describe("redactLine", () => {
  const policy = compilePolicy({
    complianceProfiles: ["GDPR", "HIPAA", "PCI_DSS", "SOC2"],
    locales: ["en-en"],
    scanTextFields: [...SCAN_TEXT_FIELDS],
    maxFieldScanLength: MAX_SCAN,
    panSeparatorChars: " -._",
    customPatterns: [BEARER_TOKEN_PATTERN, AUTH_HEADER_PATTERN]
  });

  it("redacts german passwort when de-de is included", () => {
    const policyDe = compilePolicy({
      complianceProfiles: ["GDPR"],
      locales: ["de-de"],
      scanTextFields: [...SCAN_TEXT_FIELDS],
      maxFieldScanLength: MAX_SCAN
    });
    const line = JSON.stringify({ passwort: "geheim" });
    const parsed = JSON.parse(redactLine(line, policyDe));

    expect(parsed.passwort).toBe(REDACTION_MASK);
  });

  it("redacts exact sensitive keys", () => {
    const line = JSON.stringify({
      password: "secret",
      token: "abc123"
    });

    const redacted = redactLine(line, policy);
    const parsed = JSON.parse(redacted);

    expect(parsed.password).toBe(REDACTION_MASK);
    expect(parsed.token).toBe(REDACTION_MASK);
  });

  it("redacts exp_month via exp substring rule", () => {
    const line = JSON.stringify({ exp_month: "12" });
    const parsed = JSON.parse(redactLine(line, policy));
    expect(parsed.exp_month).toBe(REDACTION_MASK);
  });

  it("redacts cvc key as payment data", () => {
    const line = JSON.stringify({
      cvc: "123"
    });

    const redacted = redactLine(line, policy);
    const parsed = JSON.parse(redacted);

    expect(parsed.cvc).toBe(REDACTION_MASK);
  });

  it("redacts card numbers in text fields", () => {
    const line = JSON.stringify({
      message: "customer card: 4111 1111 1111 1111"
    });

    const redacted = redactLine(line, policy);
    const parsed = JSON.parse(redacted);

    expect(parsed.message).toContain(REDACTION_MASK);
  });

  it("keeps non-sensitive fields unchanged", () => {
    const line = JSON.stringify({
      level: "info",
      service: "payments"
    });

    expect(redactLine(line, policy)).toBe(line);
  });

  it("preserves original json formatting when nothing is redacted", () => {
    const line = '{ "level": "info", "service": "payments" }';

    expect(redactLine(line, policy)).toBe(line);
  });

  it("uses raw scrubber on invalid JSON input", () => {
    const line = "Authorization: Bearer supersecrettoken";
    const redacted = redactLine(line, policy);

    expect(redacted.includes("supersecrettoken")).toBe(false);
  });

  it("redacts configured exact paths", () => {
    const pathPolicy = compilePolicy({
      complianceProfiles: [],
      locales: ["en-en"],
      scanTextFields: [...SCAN_TEXT_FIELDS],
      maxFieldScanLength: MAX_SCAN,
      redactPaths: ["context.traceId", "request.headers.authz"]
    });

    const line = JSON.stringify({
      context: { traceId: "trace_123", status: "ok" },
      request: { headers: { authz: "Bearer abc", host: "example.com" } }
    });
    const parsed = JSON.parse(redactLine(line, pathPolicy));

    expect(parsed.context.traceId).toBe(REDACTION_MASK);
    expect(parsed.request.headers.authz).toBe(REDACTION_MASK);
  });

  it("preserves values on excludePaths even if key-level matching would redact", () => {
    const pathPolicy = compilePolicy({
      complianceProfiles: [],
      locales: ["en-en"],
      scanTextFields: [...SCAN_TEXT_FIELDS],
      maxFieldScanLength: MAX_SCAN,
      excludePaths: ["product.token"]
    });

    const line = JSON.stringify({
      credentials: { token: "sess_123" },
      product: { token: "sku_456" }
    });
    const parsed = JSON.parse(redactLine(line, pathPolicy));

    expect(parsed.credentials.token).toBe(REDACTION_MASK);
    expect(parsed.product.token).toBe("sku_456");
  });

  it("supports pathCensor callback for exact-path hits", () => {
    const pathPolicy = compilePolicy({
      complianceProfiles: [],
      locales: ["en-en"],
      scanTextFields: [...SCAN_TEXT_FIELDS],
      maxFieldScanLength: MAX_SCAN,
      redactPaths: ["context.traceId"],
      pathCensor: (_value, path) => `MASKED:${path.join(".")}`
    });

    const line = JSON.stringify({
      context: { traceId: "trace_123", role: "user" }
    });
    const parsed = JSON.parse(redactLine(line, pathPolicy));

    expect(parsed.context.traceId).toBe("MASKED:context.traceId");
    expect(parsed.context.role).toBe("user");
  });
});
