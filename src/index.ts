/**
 * Package entry: policy compilation, line redaction helpers, and locale/registry utilities.
 *
 * Typical flow: `compilePolicy` once at startup → `redactLine` per log line.
 * For already-parsed JSON values, use {@link redactParsed} to skip parse/stringify.
 * Node.js stream transforms: import `redactTransform` and `createLineRedactingTransform` from `bluestreak/node`
 * so this entry stays free of `node:stream` (browser-friendly bundling).
 */
import { composeKeywordSet } from "./compose-keyword-set.js";
import type { CompiledPolicy, RedactionConfig } from "./types.js";

export type {
  ComplianceProfile,
  CompiledPolicy,
  LocaleId,
  LocaleTag,
  RedactionConfig,
  RedactionPreset
} from "./types.js";
export {
  buildCardCandidatePattern,
  composeKeywordSet,
  encodePathSegments,
  type ComposedPolicyParts,
  type ComposeKeywordSetInput
} from "./compose-keyword-set.js";
export {
  RECOMMENDED_BASELINE_CUSTOM_PATTERNS,
  RECOMMENDED_DEFAULT_COMPLIANCE_PROFILES,
  RECOMMENDED_DEFAULT_LOCALES
} from "./recommended-baseline.js";
export type { LocaleKeywordPack } from "./locale/locale-pack.js";
export {
  getGeneralKeywords,
  getLocalizedProfileKeywords,
  getLocalePack,
  getLocalePackByTag,
  isLocaleTag,
  resolveLocaleTag,
  SUPPORTED_LOCALE_TAGS
} from "./locale/registry.js";
export { normalizeKey } from "./normalize-key.js";
export {
  AUTH_HEADER_PATTERN,
  BEARER_TOKEN_PATTERN,
  BUILTIN_PATTERNS,
  EMAIL_PATTERN,
  luhnValid,
  REDACTION_MASK,
  redactRawHighRisk,
  redactTree,
  shouldRedactPanDigits,
  type RedactionOutcome
} from "./redact-tree.js";
export {
  redactLine,
  redactLines,
  redactParsed,
  tryRedactLine,
  tryRedactLines
} from "./redact-line.js";
export {
  LOGGING_DEFAULT_MAX_FIELD_SCAN_LENGTH,
  LOGGING_DEFAULT_SCAN_TEXT_FIELDS,
  STRICT_DEFAULT_MAX_FIELD_SCAN_LENGTH,
  STRICT_DEFAULT_SCAN_TEXT_FIELDS,
  defaultMaxFieldScanLengthForPreset,
  defaultScanTextFieldsForPreset
} from "./presets.js";
export {
  AI_PATTERNS,
  ANTHROPIC_API_KEY_PATTERN,
  AUTH_PATTERNS,
  AWS_ACCESS_KEY_PATTERN,
  CLOUD_PATTERNS,
  CRM_PATTERNS,
  DIGITALOCEAN_TOKEN_PATTERN,
  ECOMMERCE_PATTERNS,
  GITHUB_APP_TOKEN_PATTERN,
  GITHUB_FINE_GRAINED_PAT_PATTERN,
  GITHUB_OAUTH_TOKEN_PATTERN,
  GITHUB_PAT_PATTERN,
  GITLAB_DEPLOY_TOKEN_PATTERN,
  GITLAB_PAT_PATTERN,
  GITLAB_TRIGGER_TOKEN_PATTERN,
  GOOGLE_API_KEY_PATTERN,
  GRAFANA_SERVICE_TOKEN_PATTERN,
  HUBSPOT_TOKEN_PATTERN,
  HUGGINGFACE_TOKEN_PATTERN,
  JWT_PATTERN,
  MAILCHIMP_API_KEY_PATTERN,
  MAILGUN_API_KEY_PATTERN,
  MESSAGING_PATTERNS,
  MONITORING_PATTERNS,
  NEW_RELIC_INGEST_KEY_PATTERN,
  NEW_RELIC_USER_KEY_PATTERN,
  NPM_TOKEN_PATTERN,
  OPENAI_API_KEY_PATTERN,
  OPENAI_PROJECT_KEY_PATTERN,
  PAYMENT_PATTERNS,
  PLANETSCALE_TOKEN_PATTERN,
  SENDGRID_API_KEY_PATTERN,
  SERVICE_PATTERNS,
  SHOPIFY_ACCESS_TOKEN_PATTERN,
  SHOPIFY_SHARED_SECRET_PATTERN,
  SLACK_TOKEN_PATTERN,
  SOURCE_CONTROL_PATTERNS,
  SQUARE_ACCESS_TOKEN_PATTERN,
  SQUARE_APP_SECRET_PATTERN,
  STRIPE_KEY_PATTERN,
  STRIPE_RESTRICTED_KEY_PATTERN,
  TWILIO_API_KEY_PATTERN,
  VAULT_BATCH_TOKEN_PATTERN,
  VAULT_SERVICE_TOKEN_PATTERN,
  WOOCOMMERCE_CONSUMER_KEY_PATTERN,
  WOOCOMMERCE_CONSUMER_SECRET_PATTERN,
} from "./service-patterns.js";

/**
 * Build a policy from `RedactionConfig` (forwarded to {@link composeKeywordSet}).
 */
export function compilePolicy(config: RedactionConfig): CompiledPolicy {
  return composeKeywordSet({
    complianceProfiles: config.complianceProfiles,
    preset: config.preset,
    locales: config.locales,
    scanTextFields: config.scanTextFields,
    maxFieldScanLength: config.maxFieldScanLength,
    extraKeywordLists: config.extraKeywordLists,
    panSeparatorChars: config.panSeparatorChars,
    customPatterns: config.customPatterns,
    redactPaths: config.redactPaths,
    excludePaths: config.excludePaths,
    pathCensor: config.pathCensor,
  });
}

/**
 * Opinionated **baseline** policy for quick adoption: `preset: "recommended"` with optional overrides.
 * Same as `compilePolicy({ ...config, preset: "recommended" })`.
 *
 * Defaults when fields are omitted: `locales: ["en-en"]`, `complianceProfiles: ["GDPR", "PCI_DSS"]`,
 * logging-style `scanTextFields` / `maxFieldScanLength`, and a small `BUILTIN_PATTERNS` bundle on text fields.
 * Pass `customPatterns: []` to disable that baseline pattern bundle while keeping locale/profile defaults.
 */
export function compileRecommendedPolicy(config: Omit<RedactionConfig, "preset"> = {}): CompiledPolicy {
  return compilePolicy({ ...config, preset: "recommended" });
}
