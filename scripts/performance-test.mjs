import fs from "node:fs/promises";
import os from "node:os";
import process from "node:process";
import { compilePolicy, redactLine } from "../dist/index.js";

const TOTAL_LINES = 120000;
const WARMUP_LINES = 10000;
const SAMPLE_EVERY = 10;
const ROUNDS_PER_SCENARIO = 3;
const RESULTS_FILE = "PERFORMANCE_RESULTS.md";

const SCAN_TEXT_FIELDS = [
  "log",
  "message",
  "msg",
  "error",
  "stack",
  "details",
  "description",
  "body",
];

/**
 * Ten medium-complexity custom patterns representative of real PII/secret scanning needs.
 * Each has alternation, bounded quantifiers, or non-trivial character classes.
 * None have hint gates — they run unconditionally on every scanned text field value.
 */
const CUSTOM_PATTERNS = [
  // 1. US Social Security Number
  /\b\d{3}-\d{2}-\d{4}\b/g,
  // 2. US phone — optional country code, mixed separators (space / dot / hyphen), optional parens
  /\b(\+?1[\s.-]?)?\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}\b/g,
  // 3. IPv4 — full range validation via alternation (25[0-5], 2[0-4]\d, [01]?\d\d?)
  /\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b/g,
  // 4. JWT — three base64url segments (header.payload.signature)
  /eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g,
  // 5. AWS IAM access key ID
  /\bAKIA[0-9A-Z]{16}\b/g,
  // 6. Internal order reference (e.g. ORD-12345678-EUR)
  /\bORD-[0-9]{6,10}-[A-Z]{2,4}\b/g,
  // 7. UK postcode
  /\b[A-Z]{1,2}[0-9][A-Z0-9]?\s?[0-9][A-Z]{2}\b/gi,
  // 8. Simplified IBAN (2-letter country code + 2 check digits + up to 30 alphanumerics)
  /\b[A-Z]{2}[0-9]{2}[A-Z0-9]{4,30}\b/g,
  // 9. MAC address (colon or hyphen separated)
  /\b(?:[0-9A-Fa-f]{2}[:\-]){5}[0-9A-Fa-f]{2}\b/g,
  // 10. Date of birth — DD/MM/YYYY or DD-MM-YYYY or DD.MM.YYYY, 20th/21st century
  /\b(?:0?[1-9]|[12]\d|3[01])[\/\-\.](?:0?[1-9]|1[0-2])[\/\-\.](?:19|20)\d{2}\b/g,
];

function buildBaselinePolicy() {
  return compilePolicy({
    complianceProfiles: ["GDPR", "HIPAA", "PCI_DSS", "SOC2"],
    locales: ["en-en"],
    scanTextFields: SCAN_TEXT_FIELDS,
    maxFieldScanLength: 4096,
  });
}

function buildCustomPolicy() {
  return compilePolicy({
    complianceProfiles: ["GDPR", "HIPAA", "PCI_DSS", "SOC2"],
    locales: ["en-en"],
    scanTextFields: SCAN_TEXT_FIELDS,
    maxFieldScanLength: 4096,
    customPatterns: CUSTOM_PATTERNS,
  });
}

function buildExactPathPolicy() {
  return compilePolicy({
    complianceProfiles: ["GDPR", "HIPAA", "PCI_DSS", "SOC2"],
    locales: ["en-en"],
    scanTextFields: SCAN_TEXT_FIELDS,
    maxFieldScanLength: 4096,
    redactPaths: [
      "request.headers.authorization",
      "session.id",
      "user.profile.email"
    ],
    excludePaths: [
      "product.id"
    ]
  });
}

function buildExactPathDensePolicy() {
  return compilePolicy({
    complianceProfiles: ["GDPR", "HIPAA", "PCI_DSS", "SOC2"],
    locales: ["en-en"],
    scanTextFields: SCAN_TEXT_FIELDS,
    maxFieldScanLength: 4096,
    redactPaths: [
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
    ],
    excludePaths: [
      "product.id",
      "catalog.itemId"
    ]
  });
}

function buildExactPathCallbackPolicy() {
  return compilePolicy({
    complianceProfiles: ["GDPR", "HIPAA", "PCI_DSS", "SOC2"],
    locales: ["en-en"],
    scanTextFields: SCAN_TEXT_FIELDS,
    maxFieldScanLength: 4096,
    redactPaths: [
      "request.headers.authorization",
      "session.id",
      "user.profile.email"
    ],
    pathCensor: (_value, path) => `[PATH:${path.join(".")}]`
  });
}

function buildProfileWildcardPolicy() {
  return compilePolicy({
    complianceProfiles: ["*"],
    locales: ["en-en"],
    scanTextFields: SCAN_TEXT_FIELDS,
    maxFieldScanLength: 4096
  });
}

function generateLine(index) {
  const variant = index % 6;
  if (variant === 0) {
    return JSON.stringify({
      level: "info",
      service: "billing",
      password: "sample-input-password",
      token: "sample-input-token",
    });
  }
  if (variant === 1) {
    return JSON.stringify({
      message: "customer card: 4111 1111 1111 1111",
      requestId: `req-${index}`,
    });
  }
  if (variant === 2) {
    return JSON.stringify({
      message: "contact john.smith@example.com for support",
      user_id: `user-${index}`,
    });
  }
  if (variant === 3) {
    return JSON.stringify({
      log: "Authorization: Bearer verylongtokenvalue123456789",
      path: "/api/v1/payments",
    });
  }
  if (variant === 4) {
    return JSON.stringify({
      level: "debug",
      message: "cache hit",
      tags: ["cache", "fast-path"],
    });
  }
  return "Authorization: Bearer raw-token-without-json";
}

function percentile(sortedValues, percentileValue) {
  if (sortedValues.length === 0) return 0;
  const rank = Math.ceil((percentileValue / 100) * sortedValues.length) - 1;
  return sortedValues[Math.max(0, Math.min(rank, sortedValues.length - 1))];
}

function formatMs(milliseconds) {
  return milliseconds.toFixed(4);
}

function formatNumber(value) {
  return value.toLocaleString("en-US");
}

function runBenchmark(policy, timedLines) {
  const timings = [];
  const startNs = process.hrtime.bigint();
  let redactedCount = 0;

  for (let i = 0; i < TOTAL_LINES; i += 1) {
    const line = timedLines[i];
    const shouldSample = i % SAMPLE_EVERY === 0;
    if (shouldSample) {
      const t0 = process.hrtime.bigint();
      const output = redactLine(line, policy);
      const t1 = process.hrtime.bigint();
      timings.push(Number(t1 - t0) / 1_000_000);
      redactedCount += output.includes("[**REDACTED**]") ? 1 : 0;
    } else {
      const output = redactLine(line, policy);
      redactedCount += output.includes("[**REDACTED**]") ? 1 : 0;
    }
  }

  const totalMs = Number(process.hrtime.bigint() - startNs) / 1_000_000;
  timings.sort((a, b) => a - b);
  const avg = timings.reduce((s, v) => s + v, 0) / Math.max(1, timings.length);

  return {
    totalMs,
    throughputPerSec: (TOTAL_LINES / totalMs) * 1000,
    redactedCount,
    avg,
    p50: percentile(timings, 50),
    p95: percentile(timings, 95),
    p99: percentile(timings, 99),
  };
}

function median(values) {
  if (values.length === 0) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  if (sorted.length % 2 === 1) return sorted[mid];
  return (sorted[mid - 1] + sorted[mid]) / 2;
}

function pct(a, b) {
  const delta = ((b - a) / a) * 100;
  return (delta >= 0 ? "+" : "") + delta.toFixed(1) + "%";
}

async function main() {
  process.stdout.write("Building policies…\n");
  const scenarios = [
    { name: "Baseline", policy: buildBaselinePolicy() },
    { name: "+10 custom patterns", policy: buildCustomPolicy() },
    { name: "Exact-path policy (3 paths)", policy: buildExactPathPolicy() },
    { name: "Exact-path policy (10 paths)", policy: buildExactPathDensePolicy() },
    { name: "Exact-path policy (callback censor)", policy: buildExactPathCallbackPolicy() },
    { name: 'Profile wildcard ["*"]', policy: buildProfileWildcardPolicy() }
  ];

  process.stdout.write("Warming up policies…\n");
  const warmupLines = Array.from({ length: WARMUP_LINES }, (_, i) =>
    generateLine(i),
  );
  for (const scenario of scenarios) {
    process.stdout.write(`- ${scenario.name}\n`);
    for (const line of warmupLines) redactLine(line, scenario.policy);
  }

  const timedLines = Array.from({ length: TOTAL_LINES }, (_, i) =>
    generateLine(i + WARMUP_LINES),
  );

  process.stdout.write("Running benchmark scenarios…\n");
  const results = scenarios.map((scenario) => {
    process.stdout.write(`- ${scenario.name}\n`);
    const runs = [];
    for (let round = 0; round < ROUNDS_PER_SCENARIO; round += 1) {
      runs.push(runBenchmark(scenario.policy, timedLines));
    }
    return {
      name: scenario.name,
      totalMs: median(runs.map((run) => run.totalMs)),
      throughputPerSec: median(runs.map((run) => run.throughputPerSec)),
      redactedCount: median(runs.map((run) => run.redactedCount)),
      avg: median(runs.map((run) => run.avg)),
      p50: median(runs.map((run) => run.p50)),
      p95: median(runs.map((run) => run.p95)),
      p99: median(runs.map((run) => run.p99)),
      rounds: runs.length
    };
  });
  const base = results[0];

  const nowIso = new Date().toISOString();
  const report = [
    "## Performance Run — extended benchmark matrix",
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
    "## Benchmark Configuration",
    "",
    `- Warmup lines: ${formatNumber(WARMUP_LINES)} (separate warmup per policy)`,
    `- Timed lines: ${formatNumber(TOTAL_LINES)} (same lines for all scenarios)`,
    `- Sampling rate: 1 per ${SAMPLE_EVERY} lines`,
    `- Rounds per scenario: ${ROUNDS_PER_SCENARIO} (median reported)`,
    `- Custom patterns: ${CUSTOM_PATTERNS.length} (SSN, US phone, IPv4, JWT, AWS key, order ref, UK postcode, IBAN, MAC, date)`,
    `- Scenario count: ${results.length}`,
    "",
    "## Results",
    "",
    "| Scenario | Total elapsed (ms) | Throughput (lines/sec) | Throughput vs baseline | p95 latency (ms) | p99 latency (ms) |",
    "| --- | --- | --- | --- | --- | --- |",
    ...results.map((result, index) => {
      const throughputDelta = index === 0
        ? "baseline"
        : pct(base.throughputPerSec, result.throughputPerSec);
      return `| ${result.name} | ${formatMs(result.totalMs)} | ${formatNumber(Math.round(result.throughputPerSec))} | ${throughputDelta} | ${formatMs(result.p95)} | ${formatMs(result.p99)} |`;
    }),
    "",
    "## Relative Slowdown vs Baseline",
    "",
    "| Scenario | Slowdown |",
    "| --- | --- |",
    ...results.map((result, index) => {
      if (index === 0) {
        return "| Baseline | 1.00× |";
      }
      const slowdown = base.throughputPerSec / result.throughputPerSec;
      if (slowdown >= 1) {
        return `| ${result.name} | ${slowdown.toFixed(2)}× slower |`;
      }
      return `| ${result.name} | ${(1 / slowdown).toFixed(2)}× faster |`;
    }),
    "",
    "## Notes",
    "",
    "- Workload mixes structured JSON and invalid JSON fallback paths.",
    "- Custom patterns run unconditionally on every scanned text field (no hint gates).",
    "- Exact-path scenarios use exact include/exclude checks only (no wildcard/deep-glob matching).",
    '- `complianceProfiles: ["*"]` is compared directly with explicit profile selection.',
    "- Results are single-process, single-thread benchmark values.",
    "- Use this script as a baseline and compare against future changes.",
  ].join("\n");

  process.stdout.write("\n" + report + "\n");

  let exists = true;
  try {
    await fs.access(RESULTS_FILE);
  } catch {
    exists = false;
  }

  const finalOutput = exists
    ? `\n\n---\n\n${report}\n`
    : `# Performance Results\n\n${report}\n`;

  await fs.appendFile(RESULTS_FILE, finalOutput, "utf8");
  process.stdout.write(`\nAppended benchmark report to ${RESULTS_FILE}\n`);
}

await main();
