import fs from "node:fs/promises";
import os from "node:os";
import process from "node:process";
import fastRedact from "fast-redact";
import { compilePolicy, redactLine } from "../dist/index.js";

const RESULTS_FILE = "PERFORMANCE_RESULTS.md";
const TOTAL_LINES = 120000;
const WARMUP_LINES = 10000;
const ROUNDS = 3;

const EMPTY_LOCALE_PACK = {
  generalKeywords: [],
  profileKeywords: {
    GDPR: [],
    HIPAA: [],
    PCI_DSS: [],
    SOC2: []
  },
  patterns: []
};

function clone(value) {
  return JSON.parse(JSON.stringify(value));
}

function makeDataset(total) {
  const lines = [];
  for (let i = 0; i < total; i += 1) {
    const variant = i % 6;
    if (variant === 0) {
      lines.push({
        request: { headers: { authorization: `Bearer tok_${i}`, host: "example.com" } },
        session: { id: `sess_${i}`, status: "ok" },
        user: { profile: { email: `user${i}@example.com`, plan: "pro" } }
      });
      continue;
    }
    if (variant === 1) {
      lines.push({
        request: {
          headers: { authorization: `Bearer tok_${i}` },
          client: { ip: `10.0.0.${i % 255}`, userAgent: "Mozilla/5.0" }
        },
        context: { traceId: `trace_${i}`, spanId: `span_${i}` }
      });
      continue;
    }
    if (variant === 2) {
      lines.push({
        payment: { details: { cardLast4: "4242", token: `pay_${i}` } },
        auth: { jwt: `jwt_${i}` },
        product: { id: `sku_${i}` }
      });
      continue;
    }
    if (variant === 3) {
      lines.push({
        request: {
          headers: { authorization: `Bearer tok_${i}`, authz: `authz_${i}` },
          path: `/api/${i % 10}`
        },
        service: "orders"
      });
      continue;
    }
    if (variant === 4) {
      lines.push({
        context: { traceId: `trace_${i}`, spanId: `span_${i}` },
        request: { headers: { authorization: `Bearer tok_${i}` } },
        catalog: { itemId: `item_${i}` }
      });
      continue;
    }
    lines.push({
      context: { traceId: `trace_${i}` },
      request: { headers: { authz: `authz_${i}` } },
      message: "cache hit"
    });
  }
  return lines;
}

function makeBluestreakPolicy({ redactPaths, pathCensor }) {
  return compilePolicy({
    complianceProfiles: [],
    locales: [EMPTY_LOCALE_PACK],
    scanTextFields: ["message"],
    maxFieldScanLength: 4096,
    redactPaths,
    pathCensor
  });
}

function makeFastRedact({ redactPaths, pathCensor }) {
  return fastRedact({
    paths: redactPaths,
    censor: pathCensor ?? "[**REDACTED**]",
    serialize: false
  });
}

function runCorrectnessCheck(name, redactPaths, pathCensor, sampleObjects) {
  const policy = makeBluestreakPolicy({ redactPaths, pathCensor });
  const fr = makeFastRedact({ redactPaths, pathCensor });
  for (const source of sampleObjects) {
    const fastInput = clone(source);
    const blueInput = clone(source);
    const fastOut = fr(fastInput);
    const blueOut = JSON.parse(redactLine(JSON.stringify(blueInput), policy));
    if (JSON.stringify(fastOut) !== JSON.stringify(blueOut)) {
      throw new Error(`${name}: output mismatch between fast-redact and bluestreak exact-path mode.`);
    }
  }
}

function runPerfRound(policy, redactor, lines) {
  const start = process.hrtime.bigint();
  let redactedCount = 0;
  for (const lineObj of lines) {
    const fastObj = clone(lineObj);
    const blueLine = JSON.stringify(lineObj);
    if (redactor === "bluestreak") {
      const out = redactLine(blueLine, policy);
      redactedCount += out.includes("[**REDACTED**]") ? 1 : 0;
    } else {
      const out = policy(fastObj);
      redactedCount += JSON.stringify(out).includes("[**REDACTED**]") ? 1 : 0;
    }
  }
  const elapsedMs = Number(process.hrtime.bigint() - start) / 1_000_000;
  return {
    elapsedMs,
    throughputPerSec: (TOTAL_LINES / elapsedMs) * 1000,
    redactedRatio: (redactedCount / TOTAL_LINES) * 100
  };
}

function median(values) {
  const sorted = [...values].sort((a, b) => a - b);
  const middle = Math.floor(sorted.length / 2);
  if (sorted.length % 2 === 1) return sorted[middle];
  return (sorted[middle - 1] + sorted[middle]) / 2;
}

function formatNumber(value) {
  return value.toLocaleString("en-US");
}

function formatMs(value) {
  return value.toFixed(4);
}

async function main() {
  const sample = makeDataset(200);
  const warmup = makeDataset(WARMUP_LINES);
  const timed = makeDataset(TOTAL_LINES);

  const cases = [
    {
      name: "Exact paths (3)",
      paths: [
        "request.headers.authorization",
        "session.id",
        "user.profile.email"
      ]
    },
    {
      name: "Exact paths (10)",
      paths: [
        "request.headers.authorization",
        "session.id",
        "user.profile.email",
        "context.traceId",
        "context.spanId",
        "request.client.ip",
        "request.client.userAgent",
        "payment.details.cardLast4",
        "payment.details.token",
        "auth.jwt"
      ]
    },
    {
      name: "Exact paths (3) + callback",
      paths: [
        "request.headers.authorization",
        "session.id",
        "user.profile.email"
      ],
      pathCensor: (_value, path) => `[PATH:${path.join(".")}]`
    }
  ];

  const reportRows = [];

  for (const scenario of cases) {
    runCorrectnessCheck(scenario.name, scenario.paths, scenario.pathCensor, sample);

    const bluePolicy = makeBluestreakPolicy({
      redactPaths: scenario.paths,
      pathCensor: scenario.pathCensor
    });
    const fastPolicy = makeFastRedact({
      redactPaths: scenario.paths,
      pathCensor: scenario.pathCensor
    });

    for (const lineObj of warmup) {
      redactLine(JSON.stringify(lineObj), bluePolicy);
      fastPolicy(clone(lineObj));
    }

    const blueRounds = [];
    const fastRounds = [];

    for (let r = 0; r < ROUNDS; r += 1) {
      blueRounds.push(runPerfRound(bluePolicy, "bluestreak", timed));
      fastRounds.push(runPerfRound(fastPolicy, "fast-redact", timed));
    }

    const blueTps = median(blueRounds.map((round) => round.throughputPerSec));
    const fastTps = median(fastRounds.map((round) => round.throughputPerSec));
    const blueMs = median(blueRounds.map((round) => round.elapsedMs));
    const fastMs = median(fastRounds.map((round) => round.elapsedMs));
    const blueRatio = median(blueRounds.map((round) => round.redactedRatio));
    const fastRatio = median(fastRounds.map((round) => round.redactedRatio));
    const rel = ((blueTps - fastTps) / fastTps) * 100;

    reportRows.push({
      name: scenario.name,
      blueTps,
      fastTps,
      blueMs,
      fastMs,
      blueRatio,
      fastRatio,
      rel
    });
  }

  const nowIso = new Date().toISOString();
  const report = [
    "## fast-redact vs bluestreak — exact-path comparison",
    "",
    `Generated: ${nowIso}`,
    "",
    "## Environment",
    "",
    `- Node.js: ${process.version}`,
    `- Platform: ${process.platform} ${process.arch}`,
    `- CPU cores: ${os.cpus().length}`,
    `- Host memory (GB): ${(os.totalmem() / 1024 ** 3).toFixed(2)}`,
    "",
    "## Method",
    "",
    `- Timed objects per scenario: ${formatNumber(TOTAL_LINES)}`,
    `- Warmup objects: ${formatNumber(WARMUP_LINES)}`,
    `- Rounds per scenario: ${ROUNDS} (median)`,
    "- Bluestreak is configured with an empty locale pack and no patterns so behavior is exact-path only.",
    "- Correctness check: scenario outputs are validated equal between fast-redact and bluestreak before timing.",
    "",
    "## Results",
    "",
    "| Scenario | fast-redact (lines/sec) | bluestreak (lines/sec) | bluestreak vs fast-redact | fast-redact elapsed (ms) | bluestreak elapsed (ms) |",
    "| --- | ---: | ---: | ---: | ---: | ---: |",
    ...reportRows.map((row) => `| ${row.name} | ${formatNumber(Math.round(row.fastTps))} | ${formatNumber(Math.round(row.blueTps))} | ${row.rel >= 0 ? "+" : ""}${row.rel.toFixed(1)}% | ${formatMs(row.fastMs)} | ${formatMs(row.blueMs)} |`),
    "",
    "## Redacted Ratio Sanity Check",
    "",
    "| Scenario | fast-redact | bluestreak |",
    "| --- | ---: | ---: |",
    ...reportRows.map((row) => `| ${row.name} | ${row.fastRatio.toFixed(2)}% | ${row.blueRatio.toFixed(2)}% |`),
    "",
    "## Notes",
    "",
    "- This benchmark compares shared exact-path use-cases only (no wildcard/deep-glob, no regex-pattern scanning).",
    "- Bluestreak timings include JSON stringify + parse path (`redactLine`) by design.",
    "- fast-redact timings operate directly on JS objects with `serialize: false`.",
  ].join("\n");

  process.stdout.write(`${report}\n`);
  await fs.appendFile(RESULTS_FILE, `\n\n---\n\n${report}\n`, "utf8");
  process.stdout.write(`\nAppended comparison results to ${RESULTS_FILE}\n`);
}

await main();
