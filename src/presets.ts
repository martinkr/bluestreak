import type { RedactionPreset } from "./types.js";

/**
 * Default scan options for common `compilePolicy` / `composeKeywordSet` use cases.
 * Omitted `scanTextFields` / `maxFieldScanLength` use the **logging**-equivalent defaults unless `preset: "strict"`.
 */

/** Typical log field names for pattern scanning. */
export const LOGGING_DEFAULT_SCAN_TEXT_FIELDS: readonly string[] = [
  "log",
  "message",
  "msg",
  "error",
  "stack",
  "details",
  "description",
  "body",
];

export const LOGGING_DEFAULT_MAX_FIELD_SCAN_LENGTH = 4096;

/** Narrower field list and shorter scan cap for latency-sensitive paths. */
export const STRICT_DEFAULT_SCAN_TEXT_FIELDS: readonly string[] = ["message", "msg", "error", "stack"];

export const STRICT_DEFAULT_MAX_FIELD_SCAN_LENGTH = 2048;

export function defaultScanTextFieldsForPreset(preset: RedactionPreset | undefined): readonly string[] {
  if (preset === "strict") {
    return STRICT_DEFAULT_SCAN_TEXT_FIELDS;
  }
  return LOGGING_DEFAULT_SCAN_TEXT_FIELDS;
}

export function defaultMaxFieldScanLengthForPreset(preset: RedactionPreset | undefined): number {
  if (preset === "strict") {
    return STRICT_DEFAULT_MAX_FIELD_SCAN_LENGTH;
  }
  return LOGGING_DEFAULT_MAX_FIELD_SCAN_LENGTH;
}
