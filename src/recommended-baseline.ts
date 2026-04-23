/**
 * Opinionated defaults for `preset: "recommended"` / {@link compileRecommendedPolicy}.
 * Lives in its own module to avoid pulling `redact-tree` into `presets.ts` (cycle with `compose-keyword-set`).
 */
import { BUILTIN_PATTERNS } from "./redact-tree.js";

/** Default locale when `preset: "recommended"` and `locales` is omitted or empty. */
export const RECOMMENDED_DEFAULT_LOCALES: readonly ["en-en"] = ["en-en"];

/** Default compliance buckets when `preset: "recommended"` and `complianceProfiles` is omitted. */
export const RECOMMENDED_DEFAULT_COMPLIANCE_PROFILES: readonly ["GDPR", "PCI_DSS"] = ["GDPR", "PCI_DSS"];

/**
 * Sparse protocol-level patterns applied when `customPatterns` is **omitted** under `preset: "recommended"`.
 * If `customPatterns` is an empty array, no baseline patterns are added (escape hatch).
 * If `customPatterns` is non-empty, these are **prepended** before caller patterns.
 */
export const RECOMMENDED_BASELINE_CUSTOM_PATTERNS: readonly RegExp[] = [
  BUILTIN_PATTERNS.EMAIL,
  BUILTIN_PATTERNS.BEARER_TOKEN,
  BUILTIN_PATTERNS.AUTH_HEADER,
];
