/**
 * Build `exactKeySet`, `textFieldSet`, `cardCandidatePattern`, and `patterns` from locale packs,
 * compliance profiles, and optional extra keyword lists.
 *
 * This is the single place keyword merging happens. `compilePolicy` forwards the same options (including `extraKeywordLists` and `preset`).
 */
import {
  ALL_COMPLIANCE_PROFILES,
  type ComplianceProfile,
  type ComplianceProfileSelector,
  type RedactionPreset
} from "./types.js";
import {
  defaultMaxFieldScanLengthForPreset,
  defaultScanTextFieldsForPreset
} from "./presets.js";
import {
  getLocalePackByTag,
  resolveLocaleTag
} from "./locale/registry.js";
import type { LocaleKeywordPack } from "./locale/locale-pack.js";
import { normalizeKey } from "./normalize-key.js";
import { encodePathSegments } from "./path-encoding.js";
import {
  RECOMMENDED_BASELINE_CUSTOM_PATTERNS,
  RECOMMENDED_DEFAULT_COMPLIANCE_PROFILES,
  RECOMMENDED_DEFAULT_LOCALES,
} from "./recommended-baseline.js";

export { encodePathSegments } from "./path-encoding.js";

export interface ComposeKeywordSetInput {
  /** Which profile buckets to merge from each locale pack. Omitted or empty → general keywords only (per locale). */
  complianceProfiles?: readonly ComplianceProfileSelector[];
  /**
   * Locale sources. Each entry is either a canonical locale tag string (`"en-en"`, `"de-de"`, `"es-es"`, `"fr-fr"`)
   * that resolves to a built-in `LocaleKeywordPack`, or a `LocaleKeywordPack` object defined in your own codebase.
   * At least one entry is required.
   *
   * - Built-in: `["en-en", "de-de"]`
   * - Custom pack only: `[myPack]`
   * - Mixed: `["en-en", myPack]`
   *
   * Keywords and `patterns` from all packs are merged. Pack `patterns` are applied automatically;
   * built-in packs ship with `patterns: []` (examples commented out in source).
   *
   * **Omit or pass `[]` only when** {@link ComposeKeywordSetInput.preset} is `"recommended"` — then it defaults
   * to `["en-en"]`.
   */
  locales?: readonly (string | LocaleKeywordPack)[];
  /** Optional extra key names merged into `exactKeySet` after normalization (e.g. per-tenant fields). */
  extraKeywordLists?: readonly (readonly string[])[];
  /**
   * Chooses default `scanTextFields` / `maxFieldScanLength` when those are omitted (same semantics as
   * {@link RedactionConfig.preset}).
   */
  preset?: RedactionPreset;
  /**
   * Object keys whose string values receive pattern scanning.
   * Omit to use defaults for {@link ComposeKeywordSetInput.preset} (implicit `"logging"` when preset is omitted).
   */
  scanTextFields?: readonly string[];
  /** Max code units scanned per text field. Omit to use the default for {@link ComposeKeywordSetInput.preset}. */
  maxFieldScanLength?: number;
  /**
   * Opt-in to PAN / card number detection. See `RedactionConfig.panSeparatorChars` for the full description.
   * Omit to disable PAN detection entirely.
   */
  panSeparatorChars?: string;
  /**
   * Additional regex patterns applied after built-in and locale-pack patterns. See `RedactionConfig.customPatterns`
   * for the full description, performance implications, and flag normalisation behaviour.
   */
  customPatterns?: readonly RegExp[];
  /** Optional exact JSON paths to redact regardless of key matching. */
  redactPaths?: readonly string[];
  /** Optional exact JSON paths to preserve even when key matching would redact. */
  excludePaths?: readonly string[];
  /** Replacement for exact path redaction hits (defaults to `REDACTION_MASK`). */
  pathCensor?: string | ((value: unknown, path: readonly string[]) => unknown);
}

/** Output of `composeKeywordSet`; same shape as `CompiledPolicy` (pass through to `redactTree` / `redactLine`). */
export interface ComposedPolicyParts {
  /** Normalized key names: JSON key `normalizeKey(key)` ∈ this set → value replaced with `REDACTION_MASK`. */
  exactKeySet: Set<string>;
  /** Normalized names of object keys whose string values receive pattern scanning (email, bearer, PAN, …). */
  textFieldSet: Set<string>;
  /** Upper bound on pattern scanning per text field (characters). */
  maxFieldScanLength: number;
  /**
   * Compiled regex for PAN candidate detection, built from `panSeparatorChars`.
   * `null` when `panSeparatorChars` was not set — PAN detection is disabled.
   */
  cardCandidatePattern: RegExp | null;
  /** All patterns (locale pack + caller-supplied), normalised to always carry the `g` flag. */
  patterns: RegExp[];
  /** Canonical exact path keys to redact. */
  exactRedactPathSet: Set<string>;
  /** Canonical exact path keys to preserve. */
  exactExcludePathSet: Set<string>;
  /** Path-level redaction replacement. */
  pathCensor: string | ((value: unknown, path: readonly string[]) => unknown);
}

const WILDCARD_TOKEN = "*";
const DEEP_WILDCARD_TOKEN = "**";

function decodeQuotedSegment(raw: string): string {
  return raw.replace(/\\(["'\\\]])/g, "$1");
}

function parseExactPath(path: string): string[] {
  const trimmed = path.trim();
  if (trimmed.length === 0) {
    throw new Error('Invalid exact path: path must not be empty.');
  }
  if (trimmed.includes(DEEP_WILDCARD_TOKEN)) {
    throw new Error(`Invalid exact path "${path}": deep wildcards (** ) are not supported.`);
  }
  const segments: string[] = [];
  let index = 0;

  function assertNoWildcard(segment: string): void {
    if (segment.includes(WILDCARD_TOKEN)) {
      throw new Error(`Invalid exact path "${path}": wildcard segments are not supported.`);
    }
  }

  function readDotSegment(): void {
    const start = index;
    while (index < trimmed.length && trimmed[index] !== "." && trimmed[index] !== "[") {
      index += 1;
    }
    const segment = trimmed.slice(start, index);
    if (segment.length === 0) {
      throw new Error(`Invalid exact path "${path}": empty dot segment.`);
    }
    assertNoWildcard(segment);
    segments.push(segment);
  }

  function readBracketSegment(): void {
    index += 1; // skip '['
    if (index >= trimmed.length) {
      throw new Error(`Invalid exact path "${path}": unterminated bracket segment.`);
    }
    const quote = trimmed[index];
    if (quote === '"' || quote === "'") {
      index += 1;
      const start = index;
      while (index < trimmed.length && trimmed[index] !== quote) {
        if (trimmed[index] === "\\") {
          index += 2;
          continue;
        }
        index += 1;
      }
      if (index >= trimmed.length) {
        throw new Error(`Invalid exact path "${path}": unterminated quoted segment.`);
      }
      const raw = trimmed.slice(start, index);
      index += 1; // skip quote
      if (trimmed[index] !== "]") {
        throw new Error(`Invalid exact path "${path}": expected closing ] after quoted segment.`);
      }
      index += 1; // skip ']'
      const segment = decodeQuotedSegment(raw);
      assertNoWildcard(segment);
      segments.push(segment);
      return;
    }

    const start = index;
    while (index < trimmed.length && trimmed[index] !== "]") {
      index += 1;
    }
    if (index >= trimmed.length) {
      throw new Error(`Invalid exact path "${path}": unterminated bracket segment.`);
    }
    const raw = trimmed.slice(start, index).trim();
    index += 1; // skip ']'
    if (!/^\d+$/.test(raw)) {
      throw new Error(
        `Invalid exact path "${path}": bracket segments must be quoted keys or numeric indexes.`
      );
    }
    segments.push(raw);
  }

  while (index < trimmed.length) {
    if (trimmed[index] === ".") {
      index += 1;
      if (index >= trimmed.length) {
        throw new Error(`Invalid exact path "${path}": trailing dot is not allowed.`);
      }
    }
    if (trimmed[index] === "[") {
      readBracketSegment();
    } else {
      readDotSegment();
    }
    if (index < trimmed.length && trimmed[index] !== "." && trimmed[index] !== "[") {
      throw new Error(`Invalid exact path "${path}": unexpected token at position ${index + 1}.`);
    }
  }

  return segments;
}

function compilePathSets(
  redactPaths: readonly string[] | undefined,
  excludePaths: readonly string[] | undefined,
): { exactRedactPathSet: Set<string>; exactExcludePathSet: Set<string> } {
  const exactRedactPathSet = new Set<string>();
  const exactExcludePathSet = new Set<string>();
  const errors: string[] = [];

  for (const path of redactPaths ?? []) {
    try {
      exactRedactPathSet.add(encodePathSegments(parseExactPath(path)));
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      errors.push(`- redactPaths \`${path}\`: ${message}`);
    }
  }

  for (const path of excludePaths ?? []) {
    try {
      exactExcludePathSet.add(encodePathSegments(parseExactPath(path)));
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      errors.push(`- excludePaths \`${path}\`: ${message}`);
    }
  }

  if (errors.length > 0) {
    throw new Error(`Invalid exact path(s):\n${errors.join("\n")}`);
  }

  return { exactRedactPathSet, exactExcludePathSet };
}

function resolveComplianceProfiles(
  profiles: readonly ComplianceProfileSelector[] | undefined
): readonly ComplianceProfile[] {
  if (profiles === undefined || profiles.length === 0) {
    return [];
  }
  const hasWildcard = profiles.includes("*");
  if (!hasWildcard) {
    return profiles as readonly ComplianceProfile[];
  }
  const merged = new Set<ComplianceProfile>(ALL_COMPLIANCE_PROFILES);
  for (const profile of profiles) {
    if (profile !== "*") {
      merged.add(profile);
    }
  }
  return Array.from(merged);
}

/**
 * Build the PAN candidate regex from a string of separator characters.
 * Exported for callers who need the same compiled PAN pattern outside a policy.
 * Pass the result as `cardCandidatePattern` to `redactRawHighRisk`, or set `panSeparatorChars`
 * in `compilePolicy`/`composeKeywordSet` which calls this internally.
 *
 * Each character in `sepChars` is treated as a literal separator that may appear between two
 * consecutive digits in a candidate. Hyphens are placed at the start of the character class to
 * avoid range interpretation; `\`, `]`, and `^` are escaped.
 */
export function buildCardCandidatePattern(sepChars: string): RegExp {
  if (sepChars.length === 0) {
    // No separators — match only contiguous digit runs.
    return /\d{12,19}/g;
  }
  const hasHyphen = sepChars.includes("-");
  const withoutHyphen = sepChars
    .replace(/-/g, "")
    .replace(/[\\^\]]/g, (c) => `\\${c}`);
  // Place hyphen at the start of the class so it is never interpreted as a range operator.
  const classContent = (hasHyphen ? "-" : "") + withoutHyphen;
  return new RegExp(`\\d(?:[${classContent}]?\\d){11,18}`, "g");
}

export function normalizeGFlag(re: RegExp): RegExp {
  return re.flags.includes("g") ? re : new RegExp(re.source, re.flags + "g");
}

/**
 * Resolve a locale entry (string tag or pack object) to a `LocaleKeywordPack`.
 * Throws for unknown string tags.
 */
function resolvePack(entry: string | LocaleKeywordPack): LocaleKeywordPack {
  if (typeof entry !== "string") return entry;
  const tag = resolveLocaleTag(entry);
  if (tag === undefined) {
    throw new Error(
      `Unknown locale "${entry}". Supported tags: en-en, de-de, es-es, fr-fr.`
    );
  }
  return getLocalePackByTag(tag);
}

function assertLocales(
  locales: readonly (string | LocaleKeywordPack)[] | undefined,
): asserts locales is readonly (string | LocaleKeywordPack)[] {
  if (locales === undefined || locales.length === 0) {
    throw new Error(
      'At least one locale source is required: set "locales" to a non-empty array (e.g. ["en-en"] or [myPack]), or use preset: "recommended" to default to English only.'
    );
  }
}

function normalizeComposeKeywordSetInput(input: ComposeKeywordSetInput): ComposeKeywordSetInput {
  if (input.preset !== "recommended") {
    if (input.locales === undefined || input.locales.length === 0) {
      throw new Error(
        'At least one locale source is required: set "locales" to a non-empty array (e.g. ["en-en"]), or use preset: "recommended" to default to English only.'
      );
    }
    return input;
  }

  const locales =
    input.locales !== undefined && input.locales.length > 0
      ? input.locales
      : [...RECOMMENDED_DEFAULT_LOCALES];
  const complianceProfiles =
    input.complianceProfiles !== undefined
      ? input.complianceProfiles
      : [...RECOMMENDED_DEFAULT_COMPLIANCE_PROFILES];

  let customPatterns: readonly RegExp[] | undefined;
  if (input.customPatterns === undefined) {
    customPatterns = [...RECOMMENDED_BASELINE_CUSTOM_PATTERNS];
  } else if (input.customPatterns.length === 0) {
    customPatterns = [];
  } else {
    customPatterns = [...RECOMMENDED_BASELINE_CUSTOM_PATTERNS, ...input.customPatterns];
  }

  return {
    ...input,
    locales,
    complianceProfiles,
    customPatterns,
  };
}

function resolveScanInputs(input: ComposeKeywordSetInput): {
  scanTextFields: readonly string[];
  maxFieldScanLength: number;
} {
  const scanTextFields =
    input.scanTextFields !== undefined
      ? input.scanTextFields
      : defaultScanTextFieldsForPreset(input.preset);
  const maxFieldScanLength =
    input.maxFieldScanLength !== undefined
      ? input.maxFieldScanLength
      : defaultMaxFieldScanLengthForPreset(input.preset);
  return { scanTextFields, maxFieldScanLength };
}

function assertScanOptions(scanTextFields: readonly string[], maxFieldScanLength: number): void {
  if (scanTextFields.length === 0) {
    throw new Error(
      '"scanTextFields" must be non-empty. Omit the field to use preset defaults, or pass at least one key name.'
    );
  }
  if (maxFieldScanLength < 1) {
    throw new Error('"maxFieldScanLength" must be >= 1.');
  }
}

function mergePackIntoSet(
  pack: LocaleKeywordPack,
  profiles: readonly ComplianceProfile[],
  keywords: Set<string>
): void {
  for (const keyword of pack.generalKeywords) {
    const n = normalizeKey(keyword);
    if (n.length > 0) keywords.add(n);
  }
  for (const profile of profiles) {
    for (const keyword of pack.profileKeywords[profile]) {
      const n = normalizeKey(keyword);
      if (n.length > 0) keywords.add(n);
    }
  }
}

/**
 * Merge keywords and patterns from locale packs into a single compiled policy.
 *
 * For each entry in `locales`:
 * - If a string tag: resolved to the built-in `LocaleKeywordPack` (throws if unknown).
 * - If a `LocaleKeywordPack` object: used directly.
 *
 * From each pack:
 * - `generalKeywords` are always merged into `exactKeySet` (normalized).
 * - `profileKeywords[profile]` are merged for each profile listed in `complianceProfiles` (normalized).
 * - `patterns` are merged into the compiled `patterns` array (with `g` flag ensured).
 *
 * `extraKeywordLists` entries are merged last (after all packs). `customPatterns` are appended after
 * locale pack patterns. All patterns in the output have the `g` flag.
 */
export function composeKeywordSet(input: ComposeKeywordSetInput): ComposedPolicyParts {
  const resolved = normalizeComposeKeywordSetInput(input);
  assertLocales(resolved.locales);
  const { scanTextFields, maxFieldScanLength } = resolveScanInputs(resolved);
  assertScanOptions(scanTextFields, maxFieldScanLength);

  const keywords = new Set<string>();
  const profiles = resolveComplianceProfiles(resolved.complianceProfiles);
  const allPatterns: RegExp[] = [];

  for (const entry of resolved.locales) {
    const pack = resolvePack(entry);
    mergePackIntoSet(pack, profiles, keywords);
    for (const re of pack.patterns) {
      allPatterns.push(normalizeGFlag(re));
    }
  }

  for (const list of resolved.extraKeywordLists ?? []) {
    for (const keyword of list) {
      const n = normalizeKey(keyword);
      if (n.length > 0) keywords.add(n);
    }
  }

  for (const re of resolved.customPatterns ?? []) {
    allPatterns.push(normalizeGFlag(re));
  }

  const textFieldSet = new Set(scanTextFields.map((value) => normalizeKey(value)));
  const cardCandidatePattern =
    resolved.panSeparatorChars !== undefined
      ? buildCardCandidatePattern(resolved.panSeparatorChars)
      : null;
  const { exactRedactPathSet, exactExcludePathSet } = compilePathSets(
    resolved.redactPaths,
    resolved.excludePaths,
  );
  const pathCensor = resolved.pathCensor ?? "[**REDACTED**]";

  return {
    exactKeySet: keywords,
    textFieldSet,
    maxFieldScanLength,
    cardCandidatePattern,
    patterns: allPatterns,
    exactRedactPathSet,
    exactExcludePathSet,
    pathCensor
  };
}

export type { LocaleTag } from "./types.js";
