import type { ComplianceProfile } from "../types.js";

/**
 * Shape of each `src/locale/<tag>/index.ts` module’s `pack` export.
 *
 * - `generalKeywords`: merged into `exactKeySet` whenever this locale appears in `composeKeywordSet`’s `locales`.
 * - `profileKeywords`: merged only for profiles listed in `complianceProfiles`; each profile key must list
 *   strings for all four `ComplianceProfile` values (can be empty arrays) so the record is complete at compile time.
 * - `patterns`: regex patterns for PII formats common in this locale — national IDs, local phone formats,
 *   country-specific numbers, etc. Patterns in a pack are applied automatically when that pack is included
 *   in `locales`. Built-in packs ship with `patterns: []` (examples commented out in source); define your
 *   own pack with populated `patterns` if you need them.
 */
export interface LocaleKeywordPack {
  readonly generalKeywords: readonly string[];
  readonly profileKeywords: Readonly<Record<ComplianceProfile, readonly string[]>>;
  readonly patterns: readonly RegExp[];
}
