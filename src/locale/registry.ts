/**
 * Central registry of built-in locale packs (`src/locale/<tag>/index.ts`).
 *
 * Adding a new locale: import its `pack`, extend `LocaleTag` in `types.ts`, add to `LOCALE_PACKS` and
 * `resolveLocaleTag`, and export from this module.
 */
import type { ComplianceProfile, LocaleTag } from "../types.js";
import { pack as packDeDe } from "./de-de/index.js";
import { pack as packEnEn } from "./en-en/index.js";
import { pack as packEsEs } from "./es-es/index.js";
import { pack as packFrFr } from "./fr-fr/index.js";
import type { LocaleKeywordPack } from "./locale-pack.js";

const LOCALE_PACKS: Readonly<Record<LocaleTag, LocaleKeywordPack>> = {
  "en-en": packEnEn,
  "de-de": packDeDe,
  "es-es": packEsEs,
  "fr-fr": packFrFr
};

/** All canonical tags, in stable order (useful for UI or docs). */
export const SUPPORTED_LOCALE_TAGS: readonly LocaleTag[] = ["en-en", "de-de", "es-es", "fr-fr"];

/** Type guard for runtime checks against user input. */
export function isLocaleTag(value: string): value is LocaleTag {
  return (
    value === "en-en" ||
    value === "de-de" ||
    value === "es-es" ||
    value === "fr-fr"
  );
}

/**
 * Maps user locale strings to canonical folder tags under `src/locale/<tag>/`.
 *
 * Trims, lowercases, maps `_` → `-`. Only canonical tags (`en-en`, `de-de`, `es-es`, `fr-fr`) are
 * accepted. Unknown input returns `undefined` (composeKeywordSet treats that as an error when
 * validating `locales`; these helpers return empty arrays for unknown tags).
 */
export function resolveLocaleTag(input: string): LocaleTag | undefined {
  const normalized = input.trim().toLowerCase().replace(/_/g, "-");
  switch (normalized) {
    case "en-en":
      return "en-en";
    case "de-de":
      return "de-de";
    case "es-es":
      return "es-es";
    case "fr-fr":
      return "fr-fr";
    default:
      return undefined;
  }
}

/** Direct lookup by canonical tag (throws if tag is wrong at compile time when using `LocaleTag`). */
export function getLocalePackByTag(tag: LocaleTag): LocaleKeywordPack {
  return LOCALE_PACKS[tag];
}

/** Resolve user string then return pack, or `undefined` if unknown. */
export function getLocalePack(localeInput: string): LocaleKeywordPack | undefined {
  const tag = resolveLocaleTag(localeInput);
  if (!tag) {
    return undefined;
  }
  return LOCALE_PACKS[tag];
}

/**
 * `generalKeywords` for a locale input. Empty array if `localeInput` does not resolve (unlike composeKeywordSet,
 * this does not throw — useful for introspection only).
 */
export function getGeneralKeywords(localeInput: string): readonly string[] {
  const tag = resolveLocaleTag(localeInput);
  if (!tag) {
    return [];
  }
  return LOCALE_PACKS[tag].generalKeywords;
}

/**
 * One profile’s keyword list for a locale. Empty array if locale unknown.
 */
export function getLocalizedProfileKeywords(
  localeInput: string,
  profile: ComplianceProfile
): readonly string[] {
  const tag = resolveLocaleTag(localeInput);
  if (!tag) {
    return [];
  }
  return LOCALE_PACKS[tag].profileKeywords[profile];
}
