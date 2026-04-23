/**
 * Line-oriented redaction (`redactLine`, `redactLines`, `tryRedactLine`) without Node.js stream dependencies.
 * Safe to import from bundlers targeting the browser when you avoid `bluestreak/node`.
 */
import type { CompiledPolicy } from "./types.js";
import { redactRawHighRisk, redactTree, type RedactionOutcome } from "./redact-tree.js";

/**
 * Redact one log line.
 *
 * - Valid JSON object/array: parse → `redactTree`. If `changed` is false, returns `raw` unchanged (preserves
 *   formatting). If `changed` is true, returns `JSON.stringify` of the redacted value (may reorder keys).
 * - Parse throws `SyntaxError`: returns `redactRawHighRisk(raw)` (never throws on bad JSON).
 * - Any other error from `redactTree` propagates to the caller.
 *
 * **Known limitation:** a bare top-level JSON value (e.g. `"4111111111111111"` — a JSON string, not an object)
 * is returned unchanged because there is no field-name context to gate pattern scanning against.
 */
export function redactLine(raw: string, policy: CompiledPolicy): string {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw) as unknown;
  } catch {
    return redactRawHighRisk(raw, policy.cardCandidatePattern, policy.maxFieldScanLength, policy.patterns);
  }
  const redacted = redactTree(parsed, policy);
  if (!redacted.changed) {
    return raw;
  }
  return JSON.stringify(redacted.value);
}

/**
 * Same as `redactLine`, but never throws: on any error the original `raw` string is returned.
 * Use at process boundaries (e.g. stream transforms) when a logging fault must not take down the app.
 */
export function tryRedactLine(raw: string, policy: CompiledPolicy): string {
  try {
    return redactLine(raw, policy);
  } catch {
    return raw;
  }
}

/**
 * Run structured redaction on an already-parsed JSON value (object, array, or primitive).
 * Skips `JSON.parse` / string round-trip — ideal when a logger already gives you an object (e.g. Pino before serialize).
 */
export function redactParsed(value: unknown, policy: CompiledPolicy): RedactionOutcome {
  return redactTree(value, policy);
}

/**
 * Async-generator wrapper around `redactLine` for processing streams of log lines.
 */
export async function* redactLines(
  lines: AsyncIterable<string>,
  policy: CompiledPolicy,
): AsyncGenerator<string> {
  for await (const line of lines) {
    yield redactLine(line, policy);
  }
}

/**
 * Like `redactLines`, but uses `tryRedactLine` so a bad line never aborts the iterator.
 */
export async function* tryRedactLines(
  lines: AsyncIterable<string>,
  policy: CompiledPolicy,
): AsyncGenerator<string> {
  for await (const line of lines) {
    yield tryRedactLine(line, policy);
  }
}
