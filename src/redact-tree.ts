/**
 * Structured and raw-string redaction.
 *
 * Two paths:
 * 1. `redactTree` — walk parsed JSON; exact key hits use `REDACTION_MASK`; named text fields get pattern passes.
 * 2. `redactRawHighRisk` — no JSON shape; regex scrub for logs that failed `JSON.parse`.
 *
 * All sensitive output uses a single mask so downstream systems never branch on `[REDACTED_*]`-style categories.
 *
 * No patterns are applied by default. Configure pattern scanning via locale pack `patterns`,
 * `customPatterns`, and/or `panSeparatorChars` at policy compile time.
 */
import type { CompiledPolicy } from "./types.js";
import { encodePathSegments } from "./path-encoding.js";
import { normalizeKey } from "./normalize-key.js";

/** Single replacement token for all redacted content (key hits and pattern hits). */
export const REDACTION_MASK = "[**REDACTED**]";

// ---------------------------------------------------------------------------
// Built-in pattern constants — exported so callers can opt in explicitly.
// None of these are applied automatically; include them in a locale pack's
// `patterns` array or in `customPatterns` to activate them.
//
// Lookbehind variants (BEARER_TOKEN, AUTH_HEADER) match only the secret value,
// leaving the keyword/prefix in place (e.g. "Bearer " is preserved).
// ---------------------------------------------------------------------------

/** Email address (ASCII domains only; internationalized domains not matched). */
export const EMAIL_PATTERN =
  /\b[A-Z0-9._%+-]+@[A-Z0-9]+(?:[.-][A-Z0-9]+)*\.[A-Z]{2,}\b/gi;

/**
 * Bearer token value — preserves the "Bearer " prefix, redacts only the token.
 * Use with `scanTextFields` values. For raw authorization header lines, combine with `AUTH_HEADER_PATTERN`.
 */
export const BEARER_TOKEN_PATTERN = /(?<=\bbearer\s+)[a-z0-9\-._~+/=]+/gi;

/**
 * Value portion of an `Authorization: <value>` or `Authorization = <value>` header line.
 * Preserves the key and separator; redacts only the value.
 * Most useful in `customPatterns` or the `patterns` of a locale pack targeting raw log lines.
 */
export const AUTH_HEADER_PATTERN = /(?<=\bauthorization\b\s*[:=]\s*)[^\s,;]+/gi;

/**
 * Protocol-level patterns — universal across services, safe to include in almost every policy.
 * None are applied by default; include them in `customPatterns` to activate.
 *
 * For vendor / service-specific patterns (GitHub, Stripe, Slack, AWS, etc.) see `SERVICE_PATTERNS`
 * exported from `"bluestreak"` (source: `src/service-patterns.ts`).
 *
 * @example
 * ```ts
 * import { BUILTIN_PATTERNS, compilePolicy } from "bluestreak";
 *
 * const policy = compilePolicy({
 *   locales: ["en-en"],
 *   complianceProfiles: ["GDPR"],
 *   scanTextFields: ["message", "log"],
 *   maxFieldScanLength: 4096,
 *   panSeparatorChars: " -._",
 *   customPatterns: [
 *     BUILTIN_PATTERNS.EMAIL,
 *     BUILTIN_PATTERNS.BEARER_TOKEN,
 *     BUILTIN_PATTERNS.AUTH_HEADER,
 *   ],
 * });
 * ```
 */
export const BUILTIN_PATTERNS = {
  EMAIL: EMAIL_PATTERN,
  BEARER_TOKEN: BEARER_TOKEN_PATTERN,
  AUTH_HEADER: AUTH_HEADER_PATTERN,
} as const;

// ---------------------------------------------------------------------------
// Internal — not exported.
// ---------------------------------------------------------------------------

/** Fast digit pre-check used to gate PAN candidate scanning. */
const DIGIT_HINT_PATTERN = /\d/;

/**
 * Maximum number of characters scanned by `redactRawHighRisk` when no explicit limit is supplied.
 * Caps pattern work on pathologically large non-JSON lines (DoS protection). 64 KiB is generous
 * enough to cover any realistic log line while bounding worst-case regex cost.
 */
const RAW_SCAN_CAP = 1 << 16; // 64 KiB

export interface RedactionOutcome {
  /** Redacted JSON value (same shape as input: arrays, objects, primitives). */
  value: unknown;
  /** True if any value in the tree was replaced (used to preserve original `raw` string in `redactLine`). */
  changed: boolean;
}

/**
 * Depth-first redaction of parsed JSON.
 *
 * - Arrays: recurse each element; copy-on-write — new array only allocated on first mutation.
 * - Plain objects: only **own** enumerable keys (`Object.keys`); prototype chain ignored.
 * - Key in `exactKeySet` → value replaced with `REDACTION_MASK` (any type).
 *   **Precedence:** `exactKeySet` is checked first; if the key is also in `textFieldSet`, the
 *   exact-key replacement fires and text pattern scanning is skipped for that key.
 * - String value + key in `textFieldSet` → `redactTextField` (bounded by `policy.maxFieldScanLength`).
 * - Otherwise recurse into nested objects/arrays.
 *
 * Primitives and `null` pass through unchanged.
 * Copy-on-write: unchanged subtrees return the original node reference — no allocation on clean paths.
 *
 * **Known limitation:** only `string`-typed values in `textFieldSet` keys are pattern-scanned.
 * A JSON number at a text-field key (e.g. `{"message": 4111111111111111}`) passes through unchanged.
 */
export function redactTree(
  node: unknown,
  policy: CompiledPolicy,
): RedactionOutcome {
  const hasPathRules =
    policy.exactExcludePathSet.size > 0 ||
    policy.exactRedactPathSet.size > 0;
  return redactTreeWithPath(node, policy, [], "", hasPathRules);
}

function redactTreeWithPath(
  node: unknown,
  policy: CompiledPolicy,
  pathSegments: string[],
  pathKey: string,
  hasPathRules: boolean,
): RedactionOutcome {
  if (Array.isArray(node)) {
    let result: unknown[] | null = null;
    for (let i = 0; i < node.length; i += 1) {
      let next: RedactionOutcome;
      if (hasPathRules) {
        pathSegments.push(String(i));
        next = redactTreeWithPath(
          node[i],
          policy,
          pathSegments,
          encodePathSegments(pathSegments),
          hasPathRules
        );
        pathSegments.pop();
      } else {
        next = redactTreeWithPath(node[i], policy, pathSegments, pathKey, hasPathRules);
      }
      if (next.changed) {
        if (result === null) {
          result = node.slice(0, i);
        }
        result.push(next.value);
      } else if (result !== null) {
        result.push(node[i]);
      }
    }
    return result === null
      ? { value: node, changed: false }
      : { value: result, changed: true };
  }

  if (node !== null && typeof node === "object") {
    const nodeObj = node as Record<string, unknown>;
    const keys = Object.keys(nodeObj);
    let result: Record<string, unknown> | null = null;

    for (let i = 0; i < keys.length; i += 1) {
      const key = keys[i];
      const value = nodeObj[key];
      const normalizedKey = normalizeKey(key);
      let childPathKey = pathKey;
      if (hasPathRules) {
        pathSegments.push(key);
        childPathKey = encodePathSegments(pathSegments);
      }

      let newValue: unknown;
      let keyChanged: boolean;

      if (hasPathRules && policy.exactExcludePathSet.has(childPathKey)) {
        newValue = value;
        keyChanged = false;
      } else if (policy.exactKeySet.has(normalizedKey)) {
        newValue = REDACTION_MASK;
        keyChanged = true;
      } else if (hasPathRules && policy.exactRedactPathSet.has(childPathKey)) {
        newValue = applyPathCensor(value, pathSegments, policy.pathCensor);
        keyChanged = newValue !== value;
      } else if (
        typeof value === "string" &&
        policy.textFieldSet.has(normalizedKey)
      ) {
        newValue = redactTextField(
          value,
          policy.maxFieldScanLength,
          policy.cardCandidatePattern,
          policy.patterns,
        );
        keyChanged = newValue !== value;
      } else {
        const next = redactTreeWithPath(
          value,
          policy,
          pathSegments,
          childPathKey,
          hasPathRules
        );
        newValue = next.value;
        keyChanged = next.changed;
      }

      if (hasPathRules) {
        pathSegments.pop();
      }

      if (keyChanged && result === null) {
        // First mutation: create result and backfill all keys processed before this index.
        result = {};
        for (let j = 0; j < i; j += 1) {
          result[keys[j]] = nodeObj[keys[j]];
        }
      }

      if (result !== null) {
        result[key] = newValue;
      }
    }

    return result === null
      ? { value: node, changed: false }
      : { value: result, changed: true };
  }

  return { value: node, changed: false };
}

function applyPathCensor(
  value: unknown,
  pathSegments: readonly string[],
  censor: string | ((value: unknown, path: readonly string[]) => unknown),
): unknown {
  if (typeof censor === "function") {
    return censor(value, [...pathSegments]);
  }
  return censor;
}

/**
 * Pattern redaction for one string field, scanning at most `maxFieldScanLength` characters.
 *
 * **Suffix behaviour:** Characters after the scan window are appended unchanged (no pattern runs on the tail).
 *
 * **PAN detection:** runs only when `cardCandidatePattern` is non-null (i.e. `panSeparatorChars` was set
 * in the policy config). Candidates are validated with a Luhn check before redacting.
 *
 * **No built-in patterns are applied automatically.** All scanning is driven by the `patterns` array
 * (locale pack patterns + `customPatterns`).
 */
function redactTextField(
  text: string,
  maxFieldScanLength: number,
  cardCandidatePattern: RegExp | null,
  patterns: readonly RegExp[] = [],
): string {
  if (cardCandidatePattern === null && patterns.length === 0) {
    return text;
  }

  const len = text.length;
  const scanLen = Math.min(len, maxFieldScanLength);
  const limited = scanLen === len ? text : text.slice(0, scanLen);

  let output = limited;

  if (cardCandidatePattern !== null && DIGIT_HINT_PATTERN.test(limited)) {
    output = output.replace(cardCandidatePattern, (candidate) => {
      const digitsOnly = extractDigits(candidate);
      return shouldRedactPanDigits(digitsOnly) ? REDACTION_MASK : candidate;
    });
  }

  if (patterns.length > 0) {
    for (const re of patterns) {
      re.lastIndex = 0;
      output = output.replace(re, REDACTION_MASK);
    }
  }

  if (scanLen < len) {
    return `${output}${text.slice(scanLen)}`;
  }
  return output;
}

/**
 * Fallback scrub for non-JSON lines (or any raw string).
 *
 * Scans at most `maxScanLength` characters (default: {@link RAW_SCAN_CAP} — 64 KiB) and appends the
 * remainder unchanged. This cap prevents unbounded regex work on pathologically large non-JSON input.
 *
 * **No built-in patterns are applied automatically.** Pass the patterns you need explicitly via the
 * `patterns` argument (supplied from `policy.patterns` by `redactLine`).
 *
 * When called from `redactLine`, `policy.cardCandidatePattern` is passed so that a custom
 * `panSeparatorChars` configuration is honoured on the raw path too. `null` disables PAN detection.
 *
 * **Known PAN detection gap:** PANs formatted with separators outside `cardCandidatePattern`'s character
 * class are not matched. See `RedactionConfig.panSeparatorChars`.
 */
export function redactRawHighRisk(
  raw: string,
  cardCandidatePattern: RegExp | null = null,
  maxScanLength = RAW_SCAN_CAP,
  patterns: readonly RegExp[] = [],
): string {
  if (cardCandidatePattern === null && patterns.length === 0) return raw;

  const scanLen = Math.min(raw.length, maxScanLength);
  const limited = scanLen === raw.length ? raw : raw.slice(0, scanLen);

  let output = limited;

  if (cardCandidatePattern !== null && DIGIT_HINT_PATTERN.test(limited)) {
    output = output.replace(cardCandidatePattern, (candidate) => {
      const digitsOnly = extractDigits(candidate);
      return shouldRedactPanDigits(digitsOnly) ? REDACTION_MASK : candidate;
    });
  }

  if (patterns.length > 0) {
    for (const re of patterns) {
      re.lastIndex = 0;
      output = output.replace(re, REDACTION_MASK);
    }
  }

  if (scanLen < raw.length) {
    return `${output}${raw.slice(scanLen)}`;
  }
  return output;
}

/** True when digit string length is in PAN window and passes Luhn. */
export function shouldRedactPanDigits(digitsOnly: string): boolean {
  if (digitsOnly.length < 12 || digitsOnly.length > 19) {
    return false;
  }
  return luhnValid(digitsOnly);
}

/** Exported for tests and for callers who need the same PAN validation as redaction. */
export function luhnValid(digitsOnly: string): boolean {
  let sum = 0;
  let isDoubled = false;
  for (let index = digitsOnly.length - 1; index >= 0; index -= 1) {
    let digit = digitsOnly.charCodeAt(index) - 48;
    if (isDoubled) {
      digit *= 2;
      if (digit > 9) {
        digit -= 9;
      }
    }
    sum += digit;
    isDoubled = !isDoubled;
  }
  return sum % 10 === 0;
}

/** Strips non-digits from a PAN candidate match (separators allowed in the source string). */
function extractDigits(value: string): string {
  const digits: string[] = [];
  for (let index = 0; index < value.length; index += 1) {
    const code = value.charCodeAt(index);
    if (code >= 48 && code <= 57) {
      digits.push(value[index]);
    }
  }
  return digits.join("");
}
