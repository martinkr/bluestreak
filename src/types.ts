/**
 * Shared types for redaction config and compiled policy.
 *
 * Keys in sets are always **normalized** (see `normalizeKey`): lowercase letters and digits only, no separators.
 */
import type { LocaleKeywordPack } from "./locale/locale-pack.js";

/** Compliance buckets that select `profileKeywords` from each locale pack. */
export type ComplianceProfile = "GDPR" | "HIPAA" | "PCI_DSS" | "SOC2";
/** Input profile selector; `"*"` expands to all compliance profiles at compile time. */
export type ComplianceProfileSelector = ComplianceProfile | "*";
/** Stable list of all supported compliance profiles (used for `"*"` expansion). */
export const ALL_COMPLIANCE_PROFILES: readonly ComplianceProfile[] = ["GDPR", "HIPAA", "PCI_DSS", "SOC2"];

/** Canonical locale folder tags under `src/locale/<tag>/`. */
export type LocaleTag = "en-en" | "de-de" | "es-es" | "fr-fr";

/** Alias for `LocaleTag` (same canonical ids). */
export type LocaleId = LocaleTag;

/**
 * Policy shape presets:
 * - `"logging"` (default when omitted): wide `scanTextFields`, 4096 scan cap.
 * - `"strict"`: smaller field list, 2048 cap.
 * - `"recommended"`: opinionated **baseline** for quick adoption — see README *Recommended preset*.
 */
export type RedactionPreset = "logging" | "strict" | "recommended";

/**
 * Input to `compilePolicy` (forwarded to `composeKeywordSet`).
 */
export interface RedactionConfig {
  /**
   * Profiles to merge from each locale pack. Use `[]` if you only want `generalKeywords` from each locale.
   * When **`preset` is `"recommended"`** and this field is **omitted**, defaults to `["GDPR", "PCI_DSS"]`.
   * Otherwise omitting behaves like `composeKeywordSet` (general keywords only from locales).
   */
  complianceProfiles?: readonly ComplianceProfileSelector[];
  /**
   * Locale sources. Each entry is either a canonical locale tag or a custom `LocaleKeywordPack`.
   * When **`preset` is `"recommended"`** and this field is **omitted** (or empty), defaults to `["en-en"]`.
   * For any other preset, at least one locale is required.
   */
  locales?: readonly (string | LocaleKeywordPack)[];
  /**
   * When `scanTextFields` / `maxFieldScanLength` are omitted, defaults depend on this preset:
   * - `"logging"` (implicit when preset omitted): wide field list, 4096 code units.
   * - `"strict"`: smaller field list, 2048 code units.
   * - `"recommended"`: same scan defaults as `"logging"`, plus baseline locales/profiles/patterns — see README.
   */
  preset?: RedactionPreset;
  /**
   * Object keys (after normalization) whose **string** values are scanned for patterns.
   * Omit to use the defaults for {@link RedactionConfig.preset} (default preset behaviour matches `"logging"`).
   */
  scanTextFields?: readonly string[];
  /**
   * Max code units scanned per text field; remainder of the string is left as-is.
   * Omit to use the default for {@link RedactionConfig.preset}.
   */
  maxFieldScanLength?: number;
  /** Extra key names merged into `exactKeySet` after normalization (e.g. per-tenant fields). */
  extraKeywordLists?: readonly (readonly string[])[];
  /**
   * Opt-in to PAN / card number detection. Set to a string of characters that are allowed as a
   * single separator between adjacent digit pairs in a candidate (e.g. `" -._"` matches
   * `4111 1111 1111 1111`, `4111-1111-1111-1111`, etc.). An empty string `""` matches only
   * contiguous digit runs with no separator.
   *
   * **Omitting this field disables PAN detection entirely** — no card numbers are scanned.
   * This is the default; set it explicitly when you need card number redaction.
   *
   * **Known detection gap:** a PAN formatted with a separator character *outside* this set
   * (e.g. `4111|1111|1111|1111` when set is `" -._"`) will not be matched by the pattern scanner.
   * Key-name matching (`exactKeySet`) is unaffected. Expand this set with care — adding
   * characters that commonly appear in non-PAN digit sequences increases false-positive
   * Luhn checks and may slow scanning.
   */
  panSeparatorChars?: string;
  /**
   * Additional regex patterns applied after built-in patterns during text field and raw-string scanning.
   * Each match is replaced with `REDACTION_MASK`. Patterns missing the `g` flag are silently recreated
   * with it added at compile time so that all occurrences in a field are replaced, not just the first.
   *
   * **Performance:** unlike built-in patterns (which are guarded by cheap hint checks), these patterns
   * run on every scanned text field value and every raw line — there is no pre-filter. Each additional
   * pattern adds a full O(n) pass over the scan window. Keep the list short and prefer specific patterns
   * over broad ones. Compile the policy once and reuse it; never call `compilePolicy` inside a per-line
   * hot path.
   */
  customPatterns?: readonly RegExp[];
  /**
   * Optional exact JSON paths whose values should be redacted regardless of key-name matching.
   *
   * Supported syntax is exact-only (no wildcards): dot segments (`a.b.c`), bracketed string
   * segments (`a["b-c"]`), and numeric index segments (`items[0].secret`).
   */
  redactPaths?: readonly string[];
  /**
   * Optional exact JSON paths that should be preserved even when their key matches `exactKeySet`.
   * Uses the same exact-only syntax as `redactPaths`.
   */
  excludePaths?: readonly string[];
  /**
   * Replacement value for exact path redaction hits. Defaults to `REDACTION_MASK` when omitted.
   * When a function is supplied, it receives the original value and parsed path segments.
   */
  pathCensor?: string | ((value: unknown, path: readonly string[]) => unknown);
}

/**
 * Immutable policy snapshot used by `redactTree` / `redactLine`. Built by `compilePolicy` or `composeKeywordSet`.
 *
 * Both sets are `ReadonlySet` — callers must not mutate them after construction. Doing so would silently corrupt
 * redaction behaviour for all subsequent calls sharing this policy.
 */
export interface CompiledPolicy {
  exactKeySet: ReadonlySet<string>;
  textFieldSet: ReadonlySet<string>;
  maxFieldScanLength: number;
  /**
   * Compiled regex for PAN candidate detection, built from `panSeparatorChars` at policy-construction time.
   * `null` when `panSeparatorChars` was not set — PAN detection is disabled.
   */
  cardCandidatePattern: RegExp | null;
  /**
   * All patterns to apply during text field and raw-string scanning: locale pack `patterns` merged with
   * any caller-supplied `customPatterns`. All guaranteed to have the `g` flag. Empty array when none configured.
   */
  patterns: readonly RegExp[];
  /** Canonical exact path keys to redact (O(1) set lookups during traversal). */
  exactRedactPathSet: ReadonlySet<string>;
  /** Canonical exact path keys to preserve even if key-level matching would redact. */
  exactExcludePathSet: ReadonlySet<string>;
  /** Path-level redaction replacement (string or callback). */
  pathCensor: string | ((value: unknown, path: readonly string[]) => unknown);
}
