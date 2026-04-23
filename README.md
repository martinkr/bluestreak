# Bluestreak

![Bluestreak Cleaner Wrasse](./assets/logo.png "Bluestreak")

**Stop secrets and PII from reaching your logs, search indexes, and third-party tools.**

Bluestreak scrubs JSON log lines at high throughput — **exact numbers depend on your policy** (patterns, path rules, and keyword sets). On a representative benchmark (120 000 lines, mixed JSON + raw lines, median of 3 rounds), a strict baseline policy reached on the order of **600k+ lines/sec** on Apple Silicon / Node 20; see [Performance tuning](#performance-tuning) and `PERFORMANCE_RESULTS.md`. Drop it in front of your log pipeline and every field named `password`, `token`, `credit_card`, or any of hundreds of locale-aware aliases becomes `[**REDACTED**]` before the line leaves your process. Text fields like `message` and `log` are scanned for the patterns you configure — emails, bearer tokens, card numbers, known secret formats, or anything else.

Zero runtime dependencies. TypeScript-native. Node.js 20+.

---

## Use cases

Bluestreak fits anywhere you need **consistent, policy-driven scrubbing of log *lines*** (usually JSON), not only in-process object mutation.

- **Ship-side / pipeline redaction** — Run `redactLine` on each event before logs reach Elasticsearch, Datadog, S3, or a vendor SDK so secrets and PII never leave your network with the same policy everywhere.

- **Key-based PII and secrets** — Rely on merged **locale packs** and **compliance profiles** so fields like `password`, `token`, and translated or aliased key names are redacted by **normalized key matching**, without hand-maintaining huge path lists.

- **Secrets inside free text** — Use `scanTextFields` plus `customPatterns` / built-in patterns to redact emails, bearer tokens, card-like digit runs, and so on inside `message`, `stack`, `error`, or other long string fields where **path rules alone are not enough**.

- **Exact paths and carve-outs** — Use `redactPaths` for values that are sensitive at a specific location (for example `request.headers.authorization`), and `excludePaths` to **preserve** known-safe values (for example a public `product.id`) even when the bare key would otherwise match a global sensitive list.

- **Non-JSON and broken lines** — Lines that are not valid JSON still go through **raw high-risk scanning**, so truncated payloads, plain-text errors, or mixed formats do not bypass redaction.

- **Shared org policy** — Compile **one** `CompiledPolicy` at startup and reuse it across workers, queue consumers, and services so security and platform teams own a single definition of what "redacted" means.

**When something else is a better fit:** If you only need **fast path redaction on JavaScript objects** inside a logger (and you already control object shape), a dedicated path engine such as **`fast-redact`** (for example via Pino) can be lighter. Bluestreak targets **line-level JSON**, **combined** key + path + pattern behavior, and **operational** consistency across the log path.

---

## Install

```bash
npm install bluestreak
```

---

## Logger integration

Recipes for wiring Bluestreak into common Node loggers (dependencies stay **out** of this package):

- [Pino](docs/pino.md)
- [Winston](docs/winston.md)
- [Architecture](docs/ARCHITECTURE.md) — data flow and precedence
- [Known limitations](docs/LIMITATIONS.md)
- [Console, browser, and streams](docs/console-and-browser.md) — `console.log`, bundlers, `bluestreak/node`

The **Recommended preset** (`compileRecommendedPolicy()` / `preset: "recommended"`) is the fastest way to get English + GDPR/PCI + baseline text patterns; see [Quick start](#quick-start).

Optional smoke tests that install **Pino**, **Winston**, and Bluestreak together live outside this repository (for example `_tmp/bluestreak-logger-integration/` next to your checkout). Build Bluestreak first (`npm run build` in this repo), then `npm install` and `npm test` in that folder.

---

## Quick start

You can omit `scanTextFields` and `maxFieldScanLength` — defaults match the **logging** preset (see `LOGGING_DEFAULT_SCAN_TEXT_FIELDS` / `LOGGING_DEFAULT_MAX_FIELD_SCAN_LENGTH`). Use `preset: "strict"` for a smaller scan surface.

### Zero-config baseline (English SaaS)

For the fastest path to **reasonable** redaction (English locale, GDPR+PCI profile keywords, and a small **email / bearer / auth-header** pattern bundle on text fields), use **`compileRecommendedPolicy()`** or **`preset: "recommended"`**. This is a **named** opinionated baseline — not magic on an empty `compilePolicy({})` — so behavior stays explicit and semver-friendly.

```ts
import { compileRecommendedPolicy, redactLine } from "bluestreak";

const policy = compileRecommendedPolicy();
console.log(redactLine(JSON.stringify({ password: "x", message: "user@example.com" }), policy));
```

Override any field (locales, `complianceProfiles`, `customPatterns`, paths, …) while keeping the preset, or switch to full **`compilePolicy`** without `preset: "recommended"` when you want full control without the baseline pattern merge rules.

Compile a policy once at startup, then call `redactLine` for each log line (full control example):

```ts
import {
  compilePolicy,
  redactLine,
  BUILTIN_PATTERNS,
  SOURCE_CONTROL_PATTERNS,
  PAYMENT_PATTERNS,
  MESSAGING_PATTERNS,
} from "bluestreak";

const policy = compilePolicy({
  complianceProfiles: ["GDPR", "PCI_DSS"],
  locales: ["en-en"],
  scanTextFields: ["log", "message", "msg", "error", "stack", "body"],
  maxFieldScanLength: 4096,
  panSeparatorChars: " -._", // opt-in: detect card numbers (Luhn-validated)
  customPatterns: [
    // Protocol-level — safe for almost every policy:
    BUILTIN_PATTERNS.EMAIL,
    BUILTIN_PATTERNS.BEARER_TOKEN,
    BUILTIN_PATTERNS.AUTH_HEADER,
    // Add only the service categories your app actually uses:
    SOURCE_CONTROL_PATTERNS.GITHUB_PAT,
    PAYMENT_PATTERNS.STRIPE_KEY,
    MESSAGING_PATTERNS.SLACK_TOKEN,
  ],
});

const line = JSON.stringify({
  level: "info",
  password: "hunter2",
  message: "charged user@example.com card 4111 1111 1111 1111",
});

console.log(redactLine(line, policy));
// {"level":"info","password":"[**REDACTED**]","message":"charged [**REDACTED**] card [**REDACTED**]"}
```

The compiled policy is a plain object — share it across workers, pass it into a queue consumer, store it as a module-level constant. The only rule: call `compilePolicy` **once**, not per line.

### `preset: "recommended"` (same as `compileRecommendedPolicy()`)

| When omitted | Default |
| --- | --- |
| `locales` (or empty `[]`) | `["en-en"]` |
| `complianceProfiles` | `["GDPR", "PCI_DSS"]` |
| `scanTextFields` / `maxFieldScanLength` | Same as **logging** preset (wide field list, 4096 cap) |
| `customPatterns` | **Omitted:** three protocol patterns (`EMAIL`, `BEARER_TOKEN`, `AUTH_HEADER`). **Explicit `[]`:** no baseline patterns (escape hatch). **Non-empty:** baseline patterns are **prepended**, then yours. |

PAN detection stays **off** unless you set `panSeparatorChars`. For multilingual logs, pass `locales: ["en-en", "de-de", …]` explicitly — the preset does not guess languages beyond the default.

---

## How it works

Bluestreak uses two complementary mechanisms on every line:

**1. Key-name matching** — at compile time, keyword lists from your chosen locales and compliance profiles are merged into a single hash set. At runtime, every JSON key is normalized (lowercased, separators stripped) and checked against that set in O(1). A hit replaces the entire value with `[**REDACTED**]`, regardless of what the value looks like.

```
{ "API_KEY": "abc" }  →  normalizeKey("API_KEY") = "apikey"  →  in set  →  [**REDACTED**]
{ "api-key": "abc" }  →  normalizeKey("api-key") = "apikey"  →  in set  →  [**REDACTED**]
{ "apiKey":  "abc" }  →  normalizeKey("apiKey")  = "apikey"  →  in set  →  [**REDACTED**]
```

**2. Pattern scanning** — for fields you name in `scanTextFields` (typically `message`, `log`, `error`), the string value is scanned using the patterns you configure. Only the first `maxFieldScanLength` characters are scanned; the rest is appended unchanged so very long fields don't become a performance cliff.

Lines that fail `JSON.parse` (truncated, binary, plain text) fall through to a raw scrubber that applies the same patterns to the whole string, so nothing breaks and no sensitive content leaks on a bad line.

**No patterns run by default.** You choose exactly what gets scanned: use the exported `BUILTIN_PATTERNS` constants, patterns from a locale pack, your own regexes, or any combination.

---

## Performance tuning

Bluestreak is designed to stay fast when you **compile once** and keep hot-path work predictable. The dominant costs are usually **regex passes** on `scanTextFields`, then **how many exact-path checks** you enable; **keyword set size** (locales, profiles, `extraKeywordLists`) is usually a smaller lever because lookups are O(1).

### How we measured

Run locally with:

```bash
npm run perf
```

This executes `scripts/performance-test.mjs`: **120 000** timed lines, **10 000** warmup lines, **1 / 10** lines sampled for latency, **median of 3 rounds** per scenario (results appended to `PERFORMANCE_RESULTS.md`). The workload mixes structured JSON and invalid JSON (raw scrubber path).

Latest extended matrix on this repo’s reference machine (darwin arm64, Node v20.15.0, generated `2026-04-20T16:28:05.213Z`):

| Scenario | Throughput (lines/sec) | vs baseline |
| --- | ---: | --- |
| Baseline (profiles + locales, no extra patterns/paths) | 645 466 | — |
| +10 `customPatterns` (medium-complexity regex set) | 521 451 | **−19%** (~**1.24×** wall-clock) |
| Exact-path: 3 `redactPaths` + 1 `excludePaths` | 651 898 | ≈ parity (noise) |
| Exact-path: 10 paths + 2 excludes | 433 506 | **−33%** (~**1.49×** wall-clock) |
| Exact-path + `pathCensor` **callback** (3 paths) | 556 989 | **−14%** (~**1.16×** wall-clock) |
| `complianceProfiles: ["*"]` vs explicit four profiles | 681 628 | **+6%** in this run (treat as **noise-level**; see recommendations) |

Absolute numbers vary by CPU, thermals, Node version, and log shape — use `npm run perf` on **your** hardware after policy changes.

### Larger keyword sets (`extraKeywordLists`, more locales)

Runtime cost of a bigger `exactKeySet` is mostly **extra set membership checks** per key (still O(1)). In isolation, adding tens of thousands of extra keys is often **modest** compared to turning on many `customPatterns`. What grows faster is **memory** and **false-positive redactions**, not microseconds per key.

Prefer:

- merge only the **locales and profiles** you need;
- use `compilePolicy` / `composeKeywordSet` with `extraKeywordLists` for tenant-specific names, still compiled **once** per deployment or tenant.

### Recommendations (practical order)

1. **Compile one policy per hot path** — call `compilePolicy` / `composeKeywordSet` at startup, never per line.
2. **Minimize `customPatterns`** — each pattern is a full pass over the scanned prefix of every matching text field; prefer tight anchors (`\b`, known prefixes) and the shortest list that meets compliance.
3. **Use exact paths sparingly** — `redactPaths` / `excludePaths` are cheap in small numbers; **keep lists short** (often ≤ 5 paths per policy for ultra-hot pipes). If you need many paths, **split policies by module** instead of one mega-policy.
4. **Prefer a static `pathCensor` string** over a callback in latency-sensitive code; use callbacks only where masking logic must vary by path/value.
5. **Choose profiles deliberately** — `complianceProfiles: ["*"]` is convenient for “load everything”; explicit profiles reduce surprise redactions and keep the keyword surface easier to reason about. Throughput vs explicit selection can be a wash in benchmarks.
6. **Re-run `npm run perf`** after material policy edits and compare new blocks in `PERFORMANCE_RESULTS.md`.

---

## Common recipes

### Process a file line by line

```ts
import { createReadStream } from "node:fs";
import { createInterface } from "node:readline";
import { compilePolicy, redactLines } from "bluestreak";

const policy = compilePolicy({
  complianceProfiles: ["GDPR", "SOC2"],
  locales: ["en-en"],
  scanTextFields: ["message", "log"],
  maxFieldScanLength: 4096,
});

const rl = createInterface({
  input: createReadStream("app.log"),
  crlfDelay: Infinity,
});

for await (const line of redactLines(rl, policy)) {
  process.stdout.write(line + "\n");
}
```

### Stream vs non-stream mode

Bluestreak supports two execution modes with the same policy and matching behavior:

| Mode         | Use when                                                       | Entry point       | Typical APIs                                                                  |
| ------------ | -------------------------------------------------------------- | ----------------- | ----------------------------------------------------------------------------- |
| Non-stream   | You already have a line/object in app code                     | `bluestreak`      | `redactLine`, `tryRedactLine`, `redactParsed`, `redactLines`                 |
| Stream       | You are piping log output through Node streams/transports      | `bluestreak/node` | `createLineRedactingTransform`, `redactTransform`                             |

#### Non-stream mode use case: redact directly in app code

Use this for request handlers, jobs, CLI commands, or browser logging wrappers where you call redaction directly:

```ts
import { compileRecommendedPolicy, redactLine } from "bluestreak";

const policy = compileRecommendedPolicy();

const line = JSON.stringify({
  level: "info",
  message: "user logged in with email alice@example.com",
  authorization: "Bearer secret-token-value",
});

const redacted = redactLine(line, policy);
console.log(redacted);
```

#### Stream mode use case: redact inline in a pipeline

Use this for Pino/Winston transports, file pipelines, or log shipping where data flows through Node streams:

```ts
import { createReadStream, createWriteStream } from "node:fs";
import { compileRecommendedPolicy } from "bluestreak";
import { createLineRedactingTransform } from "bluestreak/node";

const policy = compileRecommendedPolicy();

createReadStream("app.log")
  .pipe(createLineRedactingTransform(policy, { safe: true }))
  .pipe(createWriteStream("app.redacted.log"));
```

Both modes share the same `CompiledPolicy`; only the integration style differs.

### Pipe through a Node.js stream

Use the **`bluestreak/node`** entry so your bundle does not pull `node:stream` when you only need `redactLine` in the browser.

**Line-buffered transform** (handles chunk boundaries; no `split2` required):

```ts
import { createReadStream, createWriteStream } from "node:fs";
import { compilePolicy } from "bluestreak";
import { createLineRedactingTransform } from "bluestreak/node";

const policy = compilePolicy({ complianceProfiles: ["GDPR"], locales: ["en-en"] });

createReadStream("app.log")
  .pipe(createLineRedactingTransform(policy))
  .pipe(createWriteStream("redacted.log"));
```

**One chunk == one line** (caller must split lines first, e.g. with `split2`):

```ts
import { compilePolicy } from "bluestreak";
import { redactTransform } from "bluestreak/node";
import split2 from "split2";

const policy = compilePolicy({ complianceProfiles: ["GDPR"], locales: ["en-en"] });

createReadStream("app.log")
  .pipe(split2())
  .pipe(redactTransform(policy))
  .pipe(createWriteStream("redacted.log"));
```

### Cover a multi-language codebase

One policy can cover logs that mix field names from different languages. List every locale your team uses — keywords are merged into a single set, so there's no per-line language detection:

```ts
const policy = compilePolicy({
  complianceProfiles: ["GDPR"],
  locales: ["en-en", "de-de", "fr-fr"], // password + passwort + mot_de_passe → all caught
  scanTextFields: ["message", "log"],
  maxFieldScanLength: 4096,
});
```

Supported locales: `en-en`, `de-de`, `es-es`, `fr-fr`.

### Non-JSON input

`redactLine` never throws. If the input isn't valid JSON, it falls back to a raw scrubber that applies the same configured patterns to the whole string:

```ts
// policy configured with BUILTIN_PATTERNS.AUTH_HEADER and BUILTIN_PATTERNS.BEARER_TOKEN
redactLine("Authorization: Bearer supersecret123", policy);
// → "Authorization: Bearer [**REDACTED**]"

redactLine("not json at all, nothing sensitive", policy);
// → "not json at all, nothing sensitive"  (returned unchanged)
```

---

## Available patterns

Key-name matching protects fields you can name. Pattern scanning protects values with a **recognisable shape**, regardless of the key. Bluestreak exports these ready-made patterns — none are applied automatically:

**Protocol-level** (`BUILTIN_PATTERNS`) — universal, safe to add to almost any policy:

| Export                          | Matches                               | Example                 |
| ------------------------------- | ------------------------------------- | ----------------------- |
| `BUILTIN_PATTERNS.EMAIL`        | Email addresses (ASCII domains)       | `user@example.com`      |
| `BUILTIN_PATTERNS.BEARER_TOKEN` | Bearer token value (prefix preserved) | `Bearer eyJhbGci…`      |
| `BUILTIN_PATTERNS.AUTH_HEADER`  | `Authorization:` header value         | `Authorization: tok123` |
| `panSeparatorChars` config      | Card numbers (Luhn-validated)         | `4111 1111 1111 1111`   |

**Vendor / service-specific** (`SERVICE_PATTERNS`) — add only the services your application uses:

| Category object           | Patterns                                                                                                                                                                                             |
| ------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `SOURCE_CONTROL_PATTERNS` | GitHub classic PAT (`ghp_`), fine-grained PAT (`github_pat_`), OAuth token (`gho_`), App token (`ghs_`); GitLab PAT (`glpat-`), trigger token (`glptt-`), deploy token (`gldt-`); npm token (`npm_`) |
| `CLOUD_PATTERNS`          | AWS access key ID (`AKIA`), Google Cloud / Firebase / Gemini API key (`AIza`), DigitalOcean token (`dop_v1_`), HashiCorp Vault service token (`hvs.`) and batch token (`hvb.`)                       |
| `PAYMENT_PATTERNS`        | Stripe secret key (`sk_live_`, `sk_test_`), Stripe restricted key (`rk_live_`, `rk_test_`), Square OAuth token (`sq0atp-`), Square app secret (`sq0csp-`)                                            |
| `MESSAGING_PATTERNS`      | Slack (`xoxb`, `xoxa`, `xoxp`, …), Twilio API key (`SK`), SendGrid (`SG.`), Mailgun (`key-`)                                                                                                         |
| `ECOMMERCE_PATTERNS`      | Shopify access token (`shpat_`), Shopify shared secret (`shpss_`), WooCommerce consumer key (`ck_`) and secret (`cs_`)                                                                               |
| `MONITORING_PATTERNS`     | New Relic user key (`NRAK-`), New Relic ingest key (`NRII-`), Grafana service account token (`glsa_`), PlanetScale token (`pscale_tkn_`)                                                             |
| `CRM_PATTERNS`            | HubSpot private app token (`pat-<cc>-<uuid>`), Mailchimp API key (`<32hex>-us<n>`)                                                                                                                   |
| `AI_PATTERNS`             | OpenAI legacy key (`sk-`), OpenAI project key (`sk-proj-`), Anthropic (`sk-ant-`), Hugging Face (`hf_`)                                                                                              |
| `AUTH_PATTERNS`           | JSON Web Token (three base64url segments)                                                                                                                                                            |

All patterns are also available on `SERVICE_PATTERNS` as a flat object, and individually by name (e.g. `GITHUB_PAT_PATTERN`, `AWS_ACCESS_KEY_PATTERN`). Category objects let you add an entire group at once without naming each pattern individually.

Card number detection is configured separately via `panSeparatorChars` (not a regex) because it requires a Luhn checksum callback that plain regexes can't express.

**What pattern scanning does not find** unless you add a pattern for it: names, addresses, phone numbers, user IDs, dates of birth, passwords stored as plain strings, or any free-form PII without a structural signature. For field-name-based matching, key-name matching is the right tool — a field named `password` is caught because its key is in `exactKeySet`.

You can also add your own patterns via `customPatterns` in `compilePolicy`, or define them in a locale pack's `patterns` array (see [Locale pack patterns](#locale-pack-patterns)).

---

## Advanced use cases

### Tenant-specific or app-specific field names

The built-in locale packs cover common API and database field names. For fields specific to your application — internal identifiers, legacy column names, third-party integrations — use `composeKeywordSet` with `extraKeywordLists`.

bluestreak lives in `node_modules` — you can't modify its locale files. `extraKeywordLists` injects additional keywords at runtime, from a config file, a database, or per-tenant:

```ts
import { composeKeywordSet, redactLine } from "bluestreak";

// Fields loaded at runtime — from a DB, config service, or per-tenant record
const tenantFields = await db.query(
  "SELECT field_name FROM sensitive_fields WHERE tenant_id = ?",
  [tenantId],
);

const policy = composeKeywordSet({
  complianceProfiles: ["GDPR"],
  locales: ["en-en"],
  extraKeywordLists: [
    tenantFields.map((r) => r.field_name), // e.g. ["legacy_account_ref", "vault_token"]
  ],
  scanTextFields: ["message", "log"],
  maxFieldScanLength: 4096,
});

redactLine(line, policy);
```

`composeKeywordSet` returns the same shape as `compilePolicy` — you can use the result directly as a `CompiledPolicy`. Build one policy per tenant and cache it; don't call this per log line.

### Defining your own locale pack

For teams that need full ownership of their locale data — custom keywords, internal vocabulary, locale-specific regex patterns — define a `LocaleKeywordPack` object in your own codebase and pass it directly in `locales`. No fork of bluestreak required.

```ts
// src/redaction/my-locale-pack.ts  (your file, your repo)
import type { LocaleKeywordPack } from "bluestreak";

export const myPack: LocaleKeywordPack = {
  generalKeywords: ["vault_token", "internal_secret", "legacy_ssn_field"],
  profileKeywords: {
    GDPR: ["customer_ref", "account_holder"],
    HIPAA: ["mrn_internal", "patient_ref"],
    PCI_DSS: ["payment_ref"],
    SOC2: [],
  },
  patterns: [
    /\bINT-\d{8}\b/g, // internal transaction ID
    /\bACCT-[A-Z0-9]{12}\b/g, // account reference
  ],
};
```

```ts
import { composeKeywordSet } from "bluestreak";
import { myPack } from "./redaction/my-locale-pack.js";

// Mix with built-in packs:
const policy = composeKeywordSet({
  locales: ["en-en", myPack],
  complianceProfiles: ["GDPR"],
  scanTextFields: ["message", "log"],
  maxFieldScanLength: 4096,
});

// Or go fully custom with no built-in packs:
const policyCustomOnly = composeKeywordSet({
  locales: [myPack],
  complianceProfiles: ["GDPR"],
  scanTextFields: ["message", "log"],
  maxFieldScanLength: 4096,
});
```

`patterns` defined in a locale pack are applied automatically when that pack is included in `locales`. Built-in packs ship with `patterns: []` — examples are commented out in `src/locale/<tag>/index.ts` so you can see what's available and include them in your own pack.

### Where to put your patterns

There are two places patterns can live, with a clear rule for which to use:

|              | `LocaleKeywordPack.patterns`                                                        | `customPatterns` in `compilePolicy`                                                       |
| ------------ | ----------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------- |
| **Use for**  | Jurisdiction-specific PII formats — IBANs, national ID numbers, local phone formats | Application-specific formats — your internal token shapes, the external services you call |
| **Scope**    | Bound to a locale pack; makes sense to ship alongside locale keywords               | Global; not tied to any region                                                            |
| **Examples** | German IBAN, French NIR, Spanish DNI                                                | AWS access keys, internal order IDs, Stripe keys                                          |

At runtime there is no difference — both are merged into the same flat list and applied identically. The split is an authoring convention so the right patterns end up in the right place as your policy grows.

### Locale pack patterns

Define patterns on a `LocaleKeywordPack` for PII formats that belong to a jurisdiction — formats you'd naturally describe as "German PII" or "French PII". When the pack is included in `locales`, its patterns are applied automatically.

Built-in packs ship with `patterns: []`. The patterns for each locale are written as commented-out code in `src/locale/<tag>/index.ts` — copy what you need into your own pack's `patterns` array:

```ts
import type { LocaleKeywordPack } from "bluestreak";
import { getLocalePackByTag } from "bluestreak";

const dePack: LocaleKeywordPack = {
  ...getLocalePackByTag("de-de"),
  patterns: [
    /\b\d{2}\s?\d{3}\s?\d{3}\s?\d{3}\b/g, // Steueridentifikationsnummer
    /\bDE\d{2}[0-9]{18}\b/g, // German IBAN
  ],
};

const policy = compilePolicy({
  locales: [dePack],
  complianceProfiles: ["GDPR"],
  scanTextFields: ["message", "log"],
  maxFieldScanLength: 4096,
});
```

### `customPatterns` — application-specific formats

Use `customPatterns` for formats that are specific to your application or the external services it integrates with — shapes that have nothing to do with any particular country or language:

```ts
const policy = compilePolicy({
  complianceProfiles: ["GDPR"],
  locales: ["en-en"],
  scanTextFields: ["message", "log"],
  maxFieldScanLength: 4096,
  customPatterns: [
    /\bORD-\d{6,10}-[A-Z]{2,4}\b/g, // internal order reference
    /\b\d{3}-\d{2}-\d{4}\b/g, // US Social Security Number
    /\bAKIA[0-9A-Z]{16}\b/g, // AWS access key
  ],
});
```

Each match is replaced with `[**REDACTED**]`. Patterns without the `g` flag are silently upgraded at compile time so all occurrences are replaced, not just the first.

> **Performance note.** All patterns — whether from a locale pack or `customPatterns` — run unconditionally on every scanned field value. Keep the combined list short, prefer anchored patterns (`\b`, known literal prefix), and run `npm run perf` after adding patterns.
>
> With the **same** 10 medium-complexity patterns on the **extended** benchmark script (120 000 lines × **median of 3 rounds**, Node.js v20.15.0, darwin arm64), `customPatterns` cost about **−19%** throughput vs baseline in the latest run — see [Performance tuning](#performance-tuning) and `PERFORMANCE_RESULTS.md` (section generated `2026-04-20T16:28:05.213Z`). Older single-shot numbers in git history can differ; always compare on your machine.

### Adjusting card number detection

By default, Bluestreak recognises card numbers with space, hyphen, period, or underscore between digit groups (`4111 1111 1111 1111`, `4111-1111-1111-1111`, etc.). The separator set is configurable:

```ts
// also catch pipe-separated formats
const policy = compilePolicy({
  // …
  panSeparatorChars: " -._|",
});

// only match contiguous digits (no separators)
const strictPolicy = compilePolicy({
  // …
  panSeparatorChars: "",
});
```

**Known gap:** a card number formatted with a separator outside the configured set won't be matched by the pattern scanner. Key-name matching (`card_number`, `pan`, etc.) is unaffected — it catches the value regardless of format.

### Processing already-parsed JSON

If you've already called `JSON.parse` yourself, call `redactTree` directly to skip the parse/stringify round-trip:

```ts
import { compilePolicy, redactTree, REDACTION_MASK } from "bluestreak";

const policy = compilePolicy({
  /* … */
});
const parsed = JSON.parse(rawLine);
const { value, changed } = redactTree(parsed, policy);

if (changed) {
  storeRedacted(JSON.stringify(value));
} else {
  storeOriginal(rawLine); // formatting preserved
}
```

---

## Compliance profiles

Pass any combination of `"GDPR"`, `"HIPAA"`, `"PCI_DSS"`, `"SOC2"` in `complianceProfiles`. You can also pass `"*"` to load all profile buckets at once. Each profile adds a curated list of field name aliases to `exactKeySet` on top of the locale's general keywords:

| Profile   | Adds keywords for                                    |
| --------- | ---------------------------------------------------- |
| `GDPR`    | Names, addresses, national IDs, location, tax IDs    |
| `HIPAA`   | Patient IDs, medical records, diagnoses, insurance   |
| `PCI_DSS` | Card numbers, CVV/CVC, expiry, track data            |
| `SOC2`    | API keys, session tokens, private keys, auth headers |

Each locale pack contains **only** its own language. `de-de` covers German field names (`vorname`, `nachname`, `steuerid`, `iban`, …); `fr-fr` covers French (`prenom`, `courriel`, `numerosecu`, …); and so on. English field names are not included in non-English packs — include `"en-en"` explicitly whenever you need English coverage. For a multilingual codebase, list all the locales you need: keywords are merged into a single set at compile time.

---

## API reference

### `compilePolicy(config)`

Builds a policy from locale packs and compliance profiles. Returns a `CompiledPolicy` that is safe to share across calls and workers.

```ts
const policy = compilePolicy({
  complianceProfiles: ["*"], // omit only when preset is "recommended" (see defaults)
  locales: ["en-en"], // required unless preset is "recommended"
  preset: "logging", // optional: "logging" | "strict" | "recommended"
  scanTextFields: ["message", "log"], // optional — omit for preset defaults
  maxFieldScanLength: 4096, // optional — omit for preset defaults
  extraKeywordLists: [["tenant_secret_key"]], // optional tenant-specific key names
  panSeparatorChars: " -._", // optional — omit to disable PAN detection
  customPatterns: [], // optional; see `preset: "recommended"` merge rules above
  redactPaths: ["session.id", "request.headers.authorization"], // optional exact path matches
  excludePaths: ["product.id"], // optional exact preserve paths
  pathCensor: "[**REDACTED**]", // optional exact-path replacement string or callback
});
```

### `compileRecommendedPolicy(config?)`

Shorthand for `compilePolicy({ ...config, preset: "recommended" })`. Accepts the same options as `compilePolicy` (all optional fields can be used as overrides).

#### Options (`compilePolicy` / `composeKeywordSet`)

| Option               | Required       | Description                                          |
| -------------------- | -------------- | ---------------------------------------------------- |
| `complianceProfiles` | No\*           | Profiles to merge; supports `"*"`. \*Unless `preset: "recommended"`, omitting means **general keywords only** (no profile buckets). With **`preset: "recommended"`**, omitting defaults to `["GDPR", "PCI_DSS"]`. |
| `locales`            | No\*           | Locale tags or packs. \*At least one required **except** when `preset: "recommended"` — then omit or `[]` defaults to `["en-en"]`. |
| `preset`             | No             | `"logging"` (implicit) \| `"strict"` \| `"recommended"` — see **Recommended preset** above |
| `scanTextFields`     | No             | Keys whose string values receive pattern scanning; omit for preset defaults |
| `maxFieldScanLength` | No             | Max characters scanned per text field; omit for preset defaults |
| `extraKeywordLists`  | No             | Extra keyword arrays merged into `exactKeySet` (same as `composeKeywordSet`) |
| `panSeparatorChars`  | No             | Characters allowed between digit groups in a PAN candidate; **omit to disable PAN detection entirely** |
| `customPatterns`     | No             | Extra regexes applied to scanned text fields                                                           |
| `redactPaths`        | No             | Exact JSON paths to redact regardless of key-level matching (exact mode only; no wildcards) |
| `excludePaths`       | No             | Exact JSON paths to preserve even when key-level matching would redact |
| `pathCensor`         | No             | Replacement for `redactPaths` hits (`string` or `(value, path) => unknown`) |

#### Exact path mode (performance-focused)

`redactPaths` / `excludePaths` are exact-path only by design. Wildcards (`*`) and deep-globs (`**`) are rejected at compile time so runtime matching stays deterministic and cheap.

---

### `redactLine(raw, policy)`

The main entry point. Parses `raw` as JSON, redacts the tree, and returns the result as a string. If nothing changed the original string is returned as-is (formatting preserved, no extra allocations). If the input isn't valid JSON, falls back to the raw scrubber.

```ts
const output = redactLine(jsonString, policy);
```

---

### `redactLines(lines, policy)`

Async generator wrapper around `redactLine`. Works with any `AsyncIterable<string>` — `readline` interfaces, async generators, stream iterators. Yields each line as soon as it is processed; unchanged lines are yielded without re-serialising.

```ts
for await (const line of redactLines(sourceIterable, policy)) {
  // …
}
```

---

### `redactTransform(policy)` — import from `bluestreak/node`

Returns a Node.js `Transform` stream. Each chunk is treated as a single complete log line. For raw byte streams where chunks don't align to newlines, split first with `readline` or `split2`, or use `createLineRedactingTransform`.

### `createLineRedactingTransform(policy, options?)` — import from `bluestreak/node`

Buffers UTF-8 chunks, splits on `\n`, redacts each complete line, and re-emits newline-terminated output. `options.safe` uses `tryRedactLine` per line.

### `tryRedactLine(raw, policy)`

Never throws; returns `raw` if redaction fails for any reason.

### `redactParsed(value, policy)`

Runs `redactTree` on an already-parsed value — avoids `JSON.parse` when you already have an object.

### `tryRedactLines(lines, policy)`

Async generator using `tryRedactLine` for each line.

### `redactTree(node, policy)`

Redacts an already-parsed JSON value in-place using copy-on-write — unchanged subtrees are returned by reference with no allocation. Returns `{ value, changed }`.

```ts
const { value, changed } = redactTree(parsedObject, policy);
```

---

### `redactRawHighRisk(raw, cardCandidatePattern?, maxScanLength?, patterns?)`

Runs pattern passes on a raw string. Called automatically by `redactLine` on parse failure, passing the compiled policy's `cardCandidatePattern` and `patterns`. The default scan cap is 64 KiB to prevent unbounded work on huge non-JSON lines. Call directly for non-JSON buffers when you already have a compiled policy or want to pass patterns ad-hoc.

---

### `composeKeywordSet(input)`

`compilePolicy` and `composeKeywordSet` accept the same options. Historically `extraKeywordLists` was only on `composeKeywordSet`; it is now available on `compilePolicy` as well.

`locales` accepts the same `(string | LocaleKeywordPack)[]` mix as `compilePolicy`. Pass your own pack objects directly:

```ts
const policy = composeKeywordSet({
  locales: ["en-en", myPack], // string tags + custom packs in one array
  extraKeywordLists: [myCustomKeys], // runtime field names
  complianceProfiles: ["GDPR"],
  scanTextFields: ["message", "log"],
  maxFieldScanLength: 4096,
});
```

---

### `normalizeKey(raw)`

The same transform used on locale pack keywords and incoming JSON keys: lowercases ASCII letters, keeps digits, drops everything else. Useful for debugging ("why didn't `X-Api-Key` match?") or validating custom keyword lists.

```ts
normalizeKey("X-Api-Key"); // → "xapikey"
normalizeKey("user_id"); // → "userid"
normalizeKey("mot_de_passe"); // → "motdepasse"
```

---

### Built-in patterns

Ready-made regex constants — none applied automatically. Import and pass to `customPatterns` or a locale pack's `patterns`.

**Protocol-level** — universal, safe to include in almost every policy:

| Export                 | Matches                                          |
| ---------------------- | ------------------------------------------------ |
| `EMAIL_PATTERN`        | Email addresses (ASCII domains)                  |
| `BEARER_TOKEN_PATTERN` | Bearer token value (preserves `Bearer ` prefix)  |
| `AUTH_HEADER_PATTERN`  | `Authorization:` / `Authorization=` header value |
| `BUILTIN_PATTERNS`     | All three of the above as a single named object  |

**Vendor / service-specific** (`src/service-patterns.ts`) — add only the services your application uses:

| Export                    | Description                                                          |
| ------------------------- | -------------------------------------------------------------------- |
| `SOURCE_CONTROL_PATTERNS` | GitHub (4 token types), GitLab (3 token types), npm                  |
| `CLOUD_PATTERNS`          | AWS, Google Cloud / Firebase / Gemini, DigitalOcean, HashiCorp Vault |
| `PAYMENT_PATTERNS`        | Stripe (secret + restricted), Square (OAuth token + app secret)      |
| `MESSAGING_PATTERNS`      | Slack, Twilio, SendGrid, Mailgun                                     |
| `ECOMMERCE_PATTERNS`      | Shopify, WooCommerce                                                 |
| `MONITORING_PATTERNS`     | New Relic, Grafana, PlanetScale                                      |
| `CRM_PATTERNS`            | HubSpot, Mailchimp                                                   |
| `AI_PATTERNS`             | OpenAI (legacy + project-scoped), Anthropic, Hugging Face            |
| `AUTH_PATTERNS`           | JSON Web Token                                                       |
| `SERVICE_PATTERNS`        | All of the above merged into one flat object                         |

Every pattern is also exported individually by name (e.g. `GITHUB_PAT_PATTERN`, `AWS_ACCESS_KEY_PATTERN`). See `src/service-patterns.ts` for the complete list with JSDoc for each entry.

### PAN / card number detection

Card detection uses a Luhn-check callback that plain regexes can't express, so it is configured separately:

| Export                                | Description                                                                                                    |
| ------------------------------------- | -------------------------------------------------------------------------------------------------------------- |
| `buildCardCandidatePattern(sepChars)` | Build the candidate regex from a separator-character string (same function used internally by `compilePolicy`) |
| `shouldRedactPanDigits(digits)`       | Returns `true` if the digit string is 12–19 chars and passes Luhn                                              |
| `luhnValid(digits)`                   | Standard Luhn check                                                                                            |

### Constants

| Export           | Description                                                                                 |
| ---------------- | ------------------------------------------------------------------------------------------- |
| `REDACTION_MASK` | The literal `"[**REDACTED**]"` — import this instead of hardcoding the string in assertions |

---

### Locale registry

Helpers for introspecting the built-in packs — useful for building UI, generating documentation, or implementing custom merge logic:

| Export                                        | Description                                                                            |
| --------------------------------------------- | -------------------------------------------------------------------------------------- |
| `SUPPORTED_LOCALE_TAGS`                       | `["en-en", "de-de", "es-es", "fr-fr"]`                                                 |
| `isLocaleTag(value)`                          | Type guard for canonical locale tags                                                   |
| `resolveLocaleTag(input)`                     | Maps locale input to a canonical tag or `undefined` (only canonical tags are accepted) |
| `getLocalePackByTag(tag)`                     | Returns the full `LocaleKeywordPack` for a canonical tag (includes `patterns`)         |
| `getLocalePack(input)`                        | Like `getLocalePackByTag` but accepts user input strings                               |
| `getGeneralKeywords(input)`                   | General keyword list for a locale                                                      |
| `getLocalizedProfileKeywords(input, profile)` | Profile-specific keyword list for a locale                                             |

---

### Exported types

`RedactionConfig`, `CompiledPolicy`, `ComplianceProfile`, `RedactionPreset`, `LocaleTag`, `LocaleId`, `LocaleKeywordPack`, `ComposedPolicyParts`, `ComposeKeywordSetInput`, `RedactionOutcome` are all exported for use in TypeScript projects.

**Preset constants** (for documentation, tests, or building your own preset): `LOGGING_DEFAULT_SCAN_TEXT_FIELDS`, `LOGGING_DEFAULT_MAX_FIELD_SCAN_LENGTH`, `STRICT_DEFAULT_*`, `RECOMMENDED_DEFAULT_LOCALES`, `RECOMMENDED_DEFAULT_COMPLIANCE_PROFILES`, `RECOMMENDED_BASELINE_CUSTOM_PATTERNS`.

---

## Tests and performance

```bash
npm test              # run the test suite (vitest)
npm run test:coverage # coverage report
npm run perf          # throughput benchmark — results appended to PERFORMANCE_RESULTS.md
```

---

## License

MIT
