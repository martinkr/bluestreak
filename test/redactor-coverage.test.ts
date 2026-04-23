import { describe, expect, it } from "vitest";
import {
  AUTH_HEADER_PATTERN,
  BEARER_TOKEN_PATTERN,
  compilePolicy,
  EMAIL_PATTERN,
  GITHUB_PAT_PATTERN,
  redactLine,
  redactTree,
  REDACTION_MASK,
  SLACK_TOKEN_PATTERN,
  STRIPE_KEY_PATTERN
} from "../src/index.js";

const SCAN = ["log", "message", "msg", "error", "stack", "details", "description", "body"] as const;
const MAX = 4096;

function policy(
  overrides: Partial<{
    complianceProfiles: ("GDPR" | "HIPAA" | "PCI_DSS" | "SOC2")[];
    locales: string[];
    maxFieldScanLength: number;
  }> = {}
) {
  return compilePolicy({
    complianceProfiles: overrides.complianceProfiles ?? ["GDPR", "HIPAA", "PCI_DSS", "SOC2"],
    locales: overrides.locales ?? ["en-en"],
    scanTextFields: [...SCAN],
    maxFieldScanLength: overrides.maxFieldScanLength ?? MAX,
    panSeparatorChars: " -._",
    customPatterns: [
      EMAIL_PATTERN,
      BEARER_TOKEN_PATTERN,
      AUTH_HEADER_PATTERN,
      GITHUB_PAT_PATTERN,
      STRIPE_KEY_PATTERN,
      SLACK_TOKEN_PATTERN
    ]
  });
}

describe("redactLine locale-inclusive value classes", () => {
  it("redacts fr jeton and de geheimnis via locale general keys", () => {
    const fr = policy({ complianceProfiles: [], locales: ["fr-fr"] });
    expect(JSON.parse(redactLine(JSON.stringify({ jeton: "t" }), fr)).jeton).toBe(REDACTION_MASK);

    const de = policy({ complianceProfiles: [], locales: ["de-de"] });
    expect(JSON.parse(redactLine(JSON.stringify({ geheimnis: "x" }), de)).geheimnis).toBe(REDACTION_MASK);
    expect(JSON.parse(redactLine(JSON.stringify({ geheimcode: "x" }), de)).geheimcode).toBe(REDACTION_MASK);
  });

  it("redacts generic PII key name via GDPR profile", () => {
    const p = policy();
    expect(JSON.parse(redactLine(JSON.stringify({ name: "Alice" }), p)).name).toBe(REDACTION_MASK);
  });

  it("redacts payment and SOC2-shaped keys", () => {
    const p = policy();
    const out = JSON.parse(
      redactLine(
        JSON.stringify({
          pan: "1",
          card_number: "2",
          session_id: "s",
          private_key: "pk",
          x_api_key: "k"
        }),
        p
      )
    );
    expect(out.pan).toBe(REDACTION_MASK);
    expect(out.card_number).toBe(REDACTION_MASK);
    expect(out.session_id).toBe(REDACTION_MASK);
    expect(out.private_key).toBe(REDACTION_MASK);
    expect(out.x_api_key).toBe(REDACTION_MASK);
  });

  it("redacts password-class keys from locale-specific stems", () => {
    const es = policy({ complianceProfiles: [], locales: ["es-es"] });
    expect(JSON.parse(redactLine(JSON.stringify({ contrasena: "x" }), es)).contrasena).toBe(REDACTION_MASK);

    const fr = policy({ complianceProfiles: [], locales: ["fr-fr"] });
    expect(JSON.parse(redactLine(JSON.stringify({ mdp: "x" }), fr)).mdp).toBe(REDACTION_MASK);
  });
});

describe("redactLine structure and text scanning", () => {
  it("redacts nested arrays and objects", () => {
    const p = policy();
    const line = JSON.stringify({
      items: [{ password: "a" }, { password: "b" }],
      nested: { token: "t" }
    });
    const parsed = JSON.parse(redactLine(line, p));
    expect(parsed.items[0].password).toBe(REDACTION_MASK);
    expect(parsed.items[1].password).toBe(REDACTION_MASK);
    expect(parsed.nested.token).toBe(REDACTION_MASK);
  });

  it("skips inherited enumerable keys when redacting plain objects", () => {
    const p = policy();
    const proto = { inheritedSecret: "do-not-crash" };
    const obj = Object.create(proto) as Record<string, unknown>;
    obj.ownField = "ok";
    const { value } = redactTree(obj, p);
    expect(value).toEqual({ ownField: "ok" });
  });

  it("leaves message unchanged when no patterns match", () => {
    const p = policy();
    const line = JSON.stringify({ message: "hello world" });
    expect(redactLine(line, p)).toBe(line);
  });

  it("redacts email in message without bearer", () => {
    const p = policy();
    const parsed = JSON.parse(
      redactLine(JSON.stringify({ message: "contact a@b.co" }), p)
    );
    expect(parsed.message).toBe(`contact ${REDACTION_MASK}`);
  });

  it("redacts bearer token inside message field", () => {
    const p = policy();
    const parsed = JSON.parse(
      redactLine(JSON.stringify({ message: "Bearer mysecrettokenvalue" }), p)
    );
    expect(parsed.message).toContain(REDACTION_MASK);
    expect(parsed.message.includes("mysecrettokenvalue")).toBe(false);
  });

  it("does not redact short digit spans in message", () => {
    const p = policy();
    const parsed = JSON.parse(
      redactLine(JSON.stringify({ message: "ref 12345678901 end" }), p)
    );
    expect(parsed.message).toBe("ref 12345678901 end");
  });

  it("does not redact 20-digit span in message (over PAN length window)", () => {
    const p = policy();
    const pan20 = "42424242424242424242";
    const parsed = JSON.parse(redactLine(JSON.stringify({ message: `x ${pan20}` }), p));
    expect(parsed.message).toContain("4242");
  });

  it("redacts valid Luhn card in message", () => {
    const p = policy();
    const parsed = JSON.parse(
      redactLine(JSON.stringify({ message: "card 4242 4242 4242 4242" }), p)
    );
    expect(parsed.message).toContain(REDACTION_MASK);
  });

  it("appends unscanned suffix when message exceeds maxFieldScanLength", () => {
    const p = policy({ maxFieldScanLength: 12 });
    const longBody = `email a@b.co${"c".repeat(30)}`;
    const line = JSON.stringify({ message: longBody });
    const out = JSON.parse(redactLine(line, p)).message as string;
    expect(out).toContain(REDACTION_MASK);
    expect(out).toBe(`email ${REDACTION_MASK}${"c".repeat(30)}`);
  });

  it("preserves top-level null unchanged", () => {
    const p = policy();
    expect(redactLine("null", p)).toBe("null");
  });

  it("preserves numbers and booleans inside objects", () => {
    const p = policy();
    const line = JSON.stringify({ n: 42, ok: true, x: null });
    expect(redactLine(line, p)).toBe(line);
  });
});

describe("customPatterns", () => {
  it("redacts a match in a text field", () => {
    const p = compilePolicy({
      complianceProfiles: [],
      locales: ["en-en"],
      scanTextFields: ["message"],
      maxFieldScanLength: 4096,
      customPatterns: [/\bORDER-\d{6,}\b/i]
    });
    const out = JSON.parse(redactLine(JSON.stringify({ message: "shipped ORDER-123456 today" }), p));
    expect(out.message).toBe(`shipped ${REDACTION_MASK} today`);
  });

  it("redacts all occurrences when pattern has no g flag (normalised at compile time)", () => {
    const p = compilePolicy({
      complianceProfiles: [],
      locales: ["en-en"],
      scanTextFields: ["message"],
      maxFieldScanLength: 4096,
      customPatterns: [/\bORDER-\d{6,}\b/i]   // no g flag
    });
    const out = JSON.parse(
      redactLine(JSON.stringify({ message: "ORDER-111111 and ORDER-222222" }), p)
    );
    expect(out.message).toBe(`${REDACTION_MASK} and ${REDACTION_MASK}`);
  });

  it("redacts a match in a raw (non-JSON) line", () => {
    const p = compilePolicy({
      complianceProfiles: [],
      locales: ["en-en"],
      scanTextFields: ["message"],
      maxFieldScanLength: 4096,
      customPatterns: [/\bORDER-\d{6,}\b/gi]
    });
    const out = redactLine("shipped ORDER-123456 today", p);
    expect(out).toBe(`shipped ${REDACTION_MASK} today`);
  });

  it("multiple patterns all apply", () => {
    const p = compilePolicy({
      complianceProfiles: [],
      locales: ["en-en"],
      scanTextFields: ["message"],
      maxFieldScanLength: 4096,
      customPatterns: [/\bORDER-\d{6,}\b/gi, /\bTXN-[A-Z0-9]{8,}\b/g]
    });
    const out = JSON.parse(
      redactLine(JSON.stringify({ message: "ORDER-123456 paid via TXN-ABCD1234" }), p)
    );
    expect(out.message).toBe(`${REDACTION_MASK} paid via ${REDACTION_MASK}`);
  });

  it("does not affect fields not in scanTextFields", () => {
    const p = compilePolicy({
      complianceProfiles: [],
      locales: ["en-en"],
      scanTextFields: ["message"],
      maxFieldScanLength: 4096,
      customPatterns: [/\bORDER-\d{6,}\b/gi]
    });
    const line = JSON.stringify({ ref: "ORDER-123456", message: "ok" });
    const out = JSON.parse(redactLine(line, p));
    expect(out.ref).toBe("ORDER-123456");   // not in scanTextFields, not in exactKeySet
    expect(out.message).toBe("ok");
  });
});

describe("panSeparatorChars", () => {
  it("redacts PAN with default separators (space, hyphen, period, underscore)", () => {
    const p = policy();
    for (const sep of [" ", "-", ".", "_"]) {
      const pan = `4242${sep}4242${sep}4242${sep}4242`;
      const out = JSON.parse(redactLine(JSON.stringify({ message: pan }), p));
      expect(out.message, `separator '${sep}'`).toContain(REDACTION_MASK);
    }
  });

  it("does NOT redact PAN with out-of-whitelist separator (known detection gap)", () => {
    const p = policy();
    const pan = "4242|4242|4242|4242";
    const out = JSON.parse(redactLine(JSON.stringify({ message: pan }), p));
    expect(out.message).toContain("4242");
  });

  it("redacts PAN with custom separator when panSeparatorChars includes it", () => {
    const p = compilePolicy({
      complianceProfiles: [],
      locales: ["en-en"],
      scanTextFields: ["message"],
      maxFieldScanLength: 4096,
      panSeparatorChars: "|"
    });
    const pan = "4242|4242|4242|4242";
    const out = JSON.parse(redactLine(JSON.stringify({ message: pan }), p));
    expect(out.message).toContain(REDACTION_MASK);
  });

  it("redacts PAN with empty panSeparatorChars (contiguous digits only)", () => {
    const p = compilePolicy({
      complianceProfiles: [],
      locales: ["en-en"],
      scanTextFields: ["message"],
      maxFieldScanLength: 4096,
      panSeparatorChars: ""
    });
    const out = JSON.parse(redactLine(JSON.stringify({ message: "card 4242424242424242" }), p));
    expect(out.message).toContain(REDACTION_MASK);
  });
});

describe("redactLine invalid JSON raw scrubber", () => {
  const p = policy();

  it("returns plain text when no high-risk hints", () => {
    expect(redactLine("not json at all", p)).toBe("not json at all");
  });

  it("scrubs bearer token in raw text", () => {
    expect(redactLine("Bearer secretvalue123", p).includes("secretvalue123")).toBe(false);
  });

  it("scrubs authorization header form in raw text", () => {
    const out = redactLine("Authorization: tok123", p);
    expect(out.includes("tok123")).toBe(false);
  });

  it("scrubs email in raw text", () => {
    expect(redactLine("x user@host.com y", p)).toContain(REDACTION_MASK);
  });

  it("scrubs github token pattern in raw text", () => {
    const out = redactLine("0 ghp_abcdefghijklmnopqrstuvwxyzabcdefghij", p);
    expect(out.includes("ghp_")).toBe(false);
  });

  it("scrubs stripe sk_live token in raw text", () => {
    const out = redactLine("k sk_live_12345678", p);
    expect(out.includes("sk_live")).toBe(false);
  });

  it("scrubs slack xoxb token in raw text", () => {
    const out = redactLine("s xoxb-1234567890-abcdefghij", p);
    expect(out.includes("xoxb")).toBe(false);
  });

  it("scrubs valid PAN in raw text", () => {
    const out = redactLine("n 4242 4242 4242 4242", p);
    expect(out).toContain(REDACTION_MASK);
  });

  it("leaves invalid Luhn PAN in raw text", () => {
    const out = redactLine("n 4242 4242 4242 4243", p);
    expect(out).toContain("4243");
  });
});
