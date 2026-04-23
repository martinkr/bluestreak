/**
 * Vendor / service-specific regex patterns.
 *
 * These are patterns for tokens and secrets that carry a well-known, service-specific prefix or
 * structure. None are applied automatically — add only the services your application actually
 * integrates with. There is no benefit to scanning for Stripe tokens in a pipeline that never
 * touches the Stripe API, and every extra pattern adds a small unconditional cost per scanned field.
 *
 * All patterns are exported individually and as grouped convenience objects by category.
 * `SERVICE_PATTERNS` merges all categories into one flat object for easy spreading.
 *
 * Usage:
 * ```ts
 * import { SERVICE_PATTERNS, PAYMENT_PATTERNS, compilePolicy } from "bluestreak";
 *
 * const policy = compilePolicy({
 *   // ...
 *   customPatterns: [
 *     PAYMENT_PATTERNS.STRIPE_KEY,
 *     SERVICE_PATTERNS.GITHUB_PAT,
 *     SERVICE_PATTERNS.JWT,
 *   ],
 * });
 * ```
 */

// ---------------------------------------------------------------------------
// Source control
// ---------------------------------------------------------------------------

/** GitHub classic personal access token (`ghp_` prefix). */
export const GITHUB_PAT_PATTERN = /\bghp_[a-z0-9]{36,255}\b/gi;

/** GitHub fine-grained personal access token (`github_pat_` prefix). */
export const GITHUB_FINE_GRAINED_PAT_PATTERN = /\bgithub_pat_[a-zA-Z0-9_]{82,255}\b/g;

/** GitHub OAuth app access token (`gho_` prefix). */
export const GITHUB_OAUTH_TOKEN_PATTERN = /\bgho_[a-z0-9]{36,255}\b/gi;

/** GitHub App installation token (`ghs_` prefix). */
export const GITHUB_APP_TOKEN_PATTERN = /\bghs_[a-z0-9]{36,255}\b/gi;

/** GitLab personal access token (`glpat-` prefix). */
export const GITLAB_PAT_PATTERN = /\bglpat-[a-zA-Z0-9_\-]{20,255}\b/g;

/** GitLab pipeline trigger token (`glptt-` prefix). */
export const GITLAB_TRIGGER_TOKEN_PATTERN = /\bglptt-[0-9a-fA-F]{40}\b/g;

/** GitLab deploy token (`gldt-` prefix). */
export const GITLAB_DEPLOY_TOKEN_PATTERN = /\bgldt-[a-zA-Z0-9_\-]{20,255}\b/g;

/** npm automation or publish token (`npm_` prefix). */
export const NPM_TOKEN_PATTERN = /\bnpm_[a-zA-Z0-9]{36}\b/g;

// ---------------------------------------------------------------------------
// Cloud providers
// ---------------------------------------------------------------------------

/** AWS IAM access key ID (`AKIA` prefix, 16 uppercase alphanumeric chars). */
export const AWS_ACCESS_KEY_PATTERN = /\bAKIA[0-9A-Z]{16}\b/g;

/** Google Cloud / Firebase API key (`AIza` prefix). */
export const GOOGLE_API_KEY_PATTERN = /\bAIza[0-9A-Za-z\-_]{35}\b/g;

/** DigitalOcean personal access token (`dop_v1_` prefix). */
export const DIGITALOCEAN_TOKEN_PATTERN = /\bdop_v1_[a-f0-9]{64}\b/g;

/** HashiCorp Vault service token (`hvs.` prefix, Vault 1.10+). */
export const VAULT_SERVICE_TOKEN_PATTERN = /\bhvs\.[a-zA-Z0-9_\-]{90,255}\b/g;

/** HashiCorp Vault batch token (`hvb.` prefix). */
export const VAULT_BATCH_TOKEN_PATTERN = /\bhvb\.[a-zA-Z0-9_\-]{90,255}\b/g;

// ---------------------------------------------------------------------------
// Payments
// ---------------------------------------------------------------------------

/** Stripe secret key (`sk_live_` or `sk_test_` prefix). */
export const STRIPE_KEY_PATTERN = /\bsk_(?:live|test)_[a-z0-9]{8,50}\b/gi;

/** Stripe restricted key (`rk_live_` or `rk_test_` prefix). */
export const STRIPE_RESTRICTED_KEY_PATTERN = /\brk_(?:live|test)_[a-z0-9]{8,50}\b/gi;

/** Square OAuth access token (`sq0atp-` prefix). */
export const SQUARE_ACCESS_TOKEN_PATTERN = /\bsq0atp-[a-zA-Z0-9\-_]{22,255}\b/g;

/** Square application secret (`sq0csp-` prefix). */
export const SQUARE_APP_SECRET_PATTERN = /\bsq0csp-[a-zA-Z0-9\-_]{43}\b/g;

// ---------------------------------------------------------------------------
// Communication & messaging
// ---------------------------------------------------------------------------

/** Slack bot, app, user, or workspace token (`xoxb`, `xoxa`, `xoxp`, `xoxr`, `xoxs` prefixes). */
export const SLACK_TOKEN_PATTERN = /\bxox[baprs]-[a-z0-9][a-z0-9-]{9,59}\b/gi;

/** Twilio API key SID (`SK` prefix, 32 hex chars). */
export const TWILIO_API_KEY_PATTERN = /\bSK[0-9a-f]{32}\b/g;

/** SendGrid API key (`SG.` prefix, two base64url segments). */
export const SENDGRID_API_KEY_PATTERN = /\bSG\.[a-zA-Z0-9_\-]{22}\.[a-zA-Z0-9_\-]{43}\b/g;

/** Mailgun API key (`key-` prefix, 32 alphanumeric chars). */
export const MAILGUN_API_KEY_PATTERN = /\bkey-[0-9a-zA-Z]{32}\b/g;

/**
 * Postmark server API token (40 hex chars with no distinctive prefix).
 * Too generic to match safely as a standalone pattern — use key-name matching
 * (`exactKeySet`) on fields named `x-postmark-server-token` / `postmark_token` instead.
 */
// export const POSTMARK_SERVER_TOKEN_PATTERN = ...  (no safe prefix available)

// ---------------------------------------------------------------------------
// E-commerce
// ---------------------------------------------------------------------------

/** Shopify private app access token (`shpat_` prefix). */
export const SHOPIFY_ACCESS_TOKEN_PATTERN = /\bshpat_[a-fA-F0-9]{32}\b/g;

/** Shopify shared secret (`shpss_` prefix). */
export const SHOPIFY_SHARED_SECRET_PATTERN = /\bshpss_[a-fA-F0-9]{32}\b/g;

/** WooCommerce consumer key (`ck_` prefix, 40 hex chars). */
export const WOOCOMMERCE_CONSUMER_KEY_PATTERN = /\bck_[a-f0-9]{40}\b/g;

/** WooCommerce consumer secret (`cs_` prefix, 40 hex chars). */
export const WOOCOMMERCE_CONSUMER_SECRET_PATTERN = /\bcs_[a-f0-9]{40}\b/g;

// ---------------------------------------------------------------------------
// Monitoring & observability
// ---------------------------------------------------------------------------

/** New Relic user API key (`NRAK-` prefix). */
export const NEW_RELIC_USER_KEY_PATTERN = /\bNRAK-[A-Z0-9]{27}\b/g;

/** New Relic ingest / license key (`NRII-` prefix). */
export const NEW_RELIC_INGEST_KEY_PATTERN = /\bNRII-[A-Z0-9]{32}\b/g;

/** Grafana service account token (`glsa_` prefix). */
export const GRAFANA_SERVICE_TOKEN_PATTERN = /\bglsa_[a-zA-Z0-9]{32}_[a-f0-9]{8}\b/g;

/** PlanetScale service token (`pscale_tkn_` prefix). */
export const PLANETSCALE_TOKEN_PATTERN = /\bpscale_tkn_[a-zA-Z0-9_]{43,255}\b/g;

// ---------------------------------------------------------------------------
// CRM & marketing
// ---------------------------------------------------------------------------

/**
 * HubSpot private app token.
 * Format: `pat-<cc>-<uuid>` where `cc` is a two-letter region code.
 */
export const HUBSPOT_TOKEN_PATTERN = /\bpat-[a-z]{2}-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/g;

/**
 * Mailchimp API key.
 * Format: 32 hex chars followed by `-us` and a datacenter number.
 */
export const MAILCHIMP_API_KEY_PATTERN = /\b[0-9a-f]{32}-us\d{1,2}\b/g;

// ---------------------------------------------------------------------------
// AI services
// ---------------------------------------------------------------------------

/** OpenAI API key (`sk-` prefix, 48 alphanumeric chars — legacy format). */
export const OPENAI_API_KEY_PATTERN = /\bsk-[a-zA-Z0-9]{48}\b/g;

/** OpenAI project-scoped API key (`sk-proj-` prefix). */
export const OPENAI_PROJECT_KEY_PATTERN = /\bsk-proj-[a-zA-Z0-9_\-]{50,255}\b/g;

/** Anthropic API key (`sk-ant-` prefix). */
export const ANTHROPIC_API_KEY_PATTERN = /\bsk-ant-[a-zA-Z0-9_\-]{40,255}\b/g;

/**
 * Google Gemini / Vertex AI API key — same `AIza` prefix and format as Google Cloud API keys.
 * Use `CLOUD_PATTERNS.GOOGLE_API_KEY` (or `GOOGLE_API_KEY_PATTERN`) — adding both would scan the same pattern twice.
 */
// export const GEMINI_API_KEY_PATTERN = GOOGLE_API_KEY_PATTERN;  // alias only — use GOOGLE_API_KEY_PATTERN

/** Hugging Face user access token (`hf_` prefix). */
export const HUGGINGFACE_TOKEN_PATTERN = /\bhf_[a-zA-Z0-9]{34,255}\b/g;

// ---------------------------------------------------------------------------
// Auth / identity
// ---------------------------------------------------------------------------

/**
 * JSON Web Token — three base64url segments separated by dots.
 * Matches any well-formed JWT regardless of issuer. High recall, may match non-sensitive
 * base64url strings in rare cases; anchor with `scanTextFields` to limit scope.
 */
export const JWT_PATTERN = /\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/g;

/**
 * Okta API token (40 alphanumeric chars, no distinctive prefix).
 * Too generic to use as a standalone pattern — match by key name (`okta_token`, `okta_api_key`, etc.) instead.
 */
// export const OKTA_API_TOKEN_PATTERN = ...  (no safe prefix available)

// ---------------------------------------------------------------------------
// Grouped convenience objects
// ---------------------------------------------------------------------------

/** Source-control service patterns. */
export const SOURCE_CONTROL_PATTERNS = {
  GITHUB_PAT: GITHUB_PAT_PATTERN,
  GITHUB_FINE_GRAINED_PAT: GITHUB_FINE_GRAINED_PAT_PATTERN,
  GITHUB_OAUTH_TOKEN: GITHUB_OAUTH_TOKEN_PATTERN,
  GITHUB_APP_TOKEN: GITHUB_APP_TOKEN_PATTERN,
  GITLAB_PAT: GITLAB_PAT_PATTERN,
  GITLAB_TRIGGER_TOKEN: GITLAB_TRIGGER_TOKEN_PATTERN,
  GITLAB_DEPLOY_TOKEN: GITLAB_DEPLOY_TOKEN_PATTERN,
  NPM_TOKEN: NPM_TOKEN_PATTERN,
} as const;

/** Cloud provider patterns. */
export const CLOUD_PATTERNS = {
  AWS_ACCESS_KEY: AWS_ACCESS_KEY_PATTERN,
  GOOGLE_API_KEY: GOOGLE_API_KEY_PATTERN,
  DIGITALOCEAN_TOKEN: DIGITALOCEAN_TOKEN_PATTERN,
  VAULT_SERVICE_TOKEN: VAULT_SERVICE_TOKEN_PATTERN,
  VAULT_BATCH_TOKEN: VAULT_BATCH_TOKEN_PATTERN,
} as const;

/** Payment service patterns. */
export const PAYMENT_PATTERNS = {
  STRIPE_KEY: STRIPE_KEY_PATTERN,
  STRIPE_RESTRICTED_KEY: STRIPE_RESTRICTED_KEY_PATTERN,
  SQUARE_ACCESS_TOKEN: SQUARE_ACCESS_TOKEN_PATTERN,
  SQUARE_APP_SECRET: SQUARE_APP_SECRET_PATTERN,
} as const;

/** Communication and messaging service patterns. */
export const MESSAGING_PATTERNS = {
  SLACK_TOKEN: SLACK_TOKEN_PATTERN,
  TWILIO_API_KEY: TWILIO_API_KEY_PATTERN,
  SENDGRID_API_KEY: SENDGRID_API_KEY_PATTERN,
  MAILGUN_API_KEY: MAILGUN_API_KEY_PATTERN,
} as const;

/** E-commerce service patterns. */
export const ECOMMERCE_PATTERNS = {
  SHOPIFY_ACCESS_TOKEN: SHOPIFY_ACCESS_TOKEN_PATTERN,
  SHOPIFY_SHARED_SECRET: SHOPIFY_SHARED_SECRET_PATTERN,
  WOOCOMMERCE_CONSUMER_KEY: WOOCOMMERCE_CONSUMER_KEY_PATTERN,
  WOOCOMMERCE_CONSUMER_SECRET: WOOCOMMERCE_CONSUMER_SECRET_PATTERN,
} as const;

/** Monitoring and observability service patterns. */
export const MONITORING_PATTERNS = {
  NEW_RELIC_USER_KEY: NEW_RELIC_USER_KEY_PATTERN,
  NEW_RELIC_INGEST_KEY: NEW_RELIC_INGEST_KEY_PATTERN,
  GRAFANA_SERVICE_TOKEN: GRAFANA_SERVICE_TOKEN_PATTERN,
  PLANETSCALE_TOKEN: PLANETSCALE_TOKEN_PATTERN,
} as const;

/** CRM and marketing platform patterns. */
export const CRM_PATTERNS = {
  HUBSPOT_TOKEN: HUBSPOT_TOKEN_PATTERN,
  MAILCHIMP_API_KEY: MAILCHIMP_API_KEY_PATTERN,
} as const;

/** AI service patterns. */
export const AI_PATTERNS = {
  OPENAI_API_KEY: OPENAI_API_KEY_PATTERN,
  OPENAI_PROJECT_KEY: OPENAI_PROJECT_KEY_PATTERN,
  ANTHROPIC_API_KEY: ANTHROPIC_API_KEY_PATTERN,
  HUGGINGFACE_TOKEN: HUGGINGFACE_TOKEN_PATTERN,
  // Gemini uses the same AIza prefix as Google Cloud API keys.
  // Add CLOUD_PATTERNS.GOOGLE_API_KEY instead — including both would scan the same pattern twice.
} as const;

/** Auth and identity patterns. */
export const AUTH_PATTERNS = {
  JWT: JWT_PATTERN,
} as const;

/**
 * All vendor / service-specific patterns as a single flat object.
 * Prefer picking individual patterns or category objects so you only scan for what you use.
 */
export const SERVICE_PATTERNS = {
  ...SOURCE_CONTROL_PATTERNS,
  ...CLOUD_PATTERNS,
  ...PAYMENT_PATTERNS,
  ...MESSAGING_PATTERNS,
  ...ECOMMERCE_PATTERNS,
  ...MONITORING_PATTERNS,
  ...CRM_PATTERNS,
  ...AI_PATTERNS,
  ...AUTH_PATTERNS,
} as const;
