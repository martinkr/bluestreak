import { Readable } from "node:stream";
import { describe, expect, it } from "vitest";
import { compilePolicy, redactLines, REDACTION_MASK } from "../src/index.js";
import { createLineRedactingTransform, redactTransform } from "../src/node.js";

const policy = compilePolicy({
  complianceProfiles: ["GDPR", "SOC2"],
  locales: ["en-en"],
  scanTextFields: ["message", "log"],
  maxFieldScanLength: 4096,
});

describe("redactLines", () => {
  it("redacts lines from an async generator source", async () => {
    async function* source() {
      yield JSON.stringify({ password: "secret" });
      yield JSON.stringify({ level: "info", message: "ok" });
    }

    const results: string[] = [];
    for await (const line of redactLines(source(), policy)) {
      results.push(line);
    }

    expect(JSON.parse(results[0]).password).toBe(REDACTION_MASK);
    expect(JSON.parse(results[1]).level).toBe("info");
  });

  it("passes unchanged lines through without re-serialising", async () => {
    const original = '{ "level": "info", "msg": "hello" }';

    async function* source() {
      yield original;
    }

    const results: string[] = [];
    for await (const line of redactLines(source(), policy)) {
      results.push(line);
    }

    expect(results[0]).toBe(original);
  });
});

describe("redactTransform", () => {
  it("redacts a string chunk", async () => {
    const transform = redactTransform(policy);
    const input = JSON.stringify({ password: "secret" });

    const result = await new Promise<string>((resolve, reject) => {
      let output = "";
      transform.on("data", (chunk: Buffer | string) => {
        output += typeof chunk === "string" ? chunk : chunk.toString("utf8");
      });
      transform.on("end", () => resolve(output));
      transform.on("error", reject);
      transform.write(input);
      transform.end();
    });

    expect(JSON.parse(result).password).toBe(REDACTION_MASK);
  });

  it("redacts a Buffer chunk", async () => {
    const transform = redactTransform(policy);
    const input = Buffer.from(JSON.stringify({ password: "secret" }), "utf8");

    const result = await new Promise<string>((resolve, reject) => {
      let output = "";
      transform.on("data", (chunk: Buffer | string) => {
        output += typeof chunk === "string" ? chunk : chunk.toString("utf8");
      });
      transform.on("end", () => resolve(output));
      transform.on("error", reject);
      transform.write(input);
      transform.end();
    });

    expect(JSON.parse(result).password).toBe(REDACTION_MASK);
  });

  it("is pipeable from a Readable", async () => {
    const lines = [JSON.stringify({ token: "abc" }), JSON.stringify({ level: "debug" })];

    const readable = Readable.from(lines);
    const transform = redactTransform(policy);

    const result = await new Promise<string[]>((resolve, reject) => {
      const chunks: string[] = [];
      transform.on("data", (chunk: Buffer | string) => {
        chunks.push(typeof chunk === "string" ? chunk : chunk.toString("utf8"));
      });
      transform.on("end", () => resolve(chunks));
      transform.on("error", reject);
      readable.pipe(transform);
    });

    expect(JSON.parse(result[0]).token).toBe(REDACTION_MASK);
    expect(JSON.parse(result[1]).level).toBe("debug");
  });
});

describe("createLineRedactingTransform", () => {
  it("redacts across chunk boundaries", async () => {
    const transform = createLineRedactingTransform(policy);
    const line = JSON.stringify({ password: "x" });
    const result = await new Promise<string>((resolve, reject) => {
      let output = "";
      transform.on("data", (chunk: Buffer | string) => {
        output += typeof chunk === "string" ? chunk : chunk.toString("utf8");
      });
      transform.on("end", () => resolve(output));
      transform.on("error", reject);
      transform.write(line.slice(0, 5));
      transform.write(line.slice(5) + "\n");
      transform.end();
    });
    expect(JSON.parse(result.trim()).password).toBe(REDACTION_MASK);
  });

  it("safe mode never errors the stream on bad JSON line", async () => {
    const transform = createLineRedactingTransform(policy, { safe: true });
    const result = await new Promise<string>((resolve, reject) => {
      let output = "";
      transform.on("data", (c: Buffer | string) => {
        output += typeof c === "string" ? c : c.toString("utf8");
      });
      transform.on("end", () => resolve(output));
      transform.on("error", reject);
      transform.write("{not json}\n");
      transform.end();
    });
    expect(result).toContain("{not json}");
  });
});
