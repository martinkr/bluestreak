/**
 * English locale pack (`en-en`).
 * Not loaded implicitly: callers must list the locale in `composeKeywordSet` / `compilePolicy` `locales`.
 */
import type { ComplianceProfile } from "../../types.js";
import type { LocaleKeywordPack } from "../locale-pack.js";

/** English (en-en) general sensitive keys — always redacted when this pack is active. */
export const generalKeywords: readonly string[] = [
  // Passwords
  "password", "passwd", "pwd", "pass", "passphrase",
  // Tokens
  "token", "access_token", "refresh_token", "id_token", "bearer_token", "auth_token",
  // Keys & secrets
  "api_key", "apikey", "api_secret", "secret", "secret_key",
  "client_secret", "signing_secret", "webhook_secret",
  // Auth
  "authorization", "auth",
  // Sessions
  "session", "session_token", "session_key",
  // Cookies & CSRF
  "cookie", "csrf_token", "csrf",
  // Card security codes
  "cvv", "cvc", "cvv2", "cvc2", "pin",
  // OTP / MFA
  "otp", "totp_secret", "mfa_secret", "mfa_code",
  // Cards (general)
  "card", "credit_card", "debit_card",
  // National identifiers
  "ssn",
  // Contact
  "email", "phone", "dob", "birthdate",
];

/** Compliance profile keywords — English / typical API field names. */
export const profileKeywords: Readonly<Record<ComplianceProfile, readonly string[]>> = {
  GDPR: [
    // Names
    "name", "full_name", "fullname", "first_name", "firstname", "last_name", "lastname",
    "surname", "given_name", "middle_name", "display_name",
    // Username / login
    "username", "user_name", "login", "user_login", "handle",
    // Address
    "address", "street", "street_address", "house_number", "city", "town",
    "state", "province", "region", "postal_code", "zip", "zip_code", "country",
    // Identifiers
    "national_id", "national_id_number", "passport", "passport_number",
    "driver_license", "drivers_license", "license_number",
    "tax_id", "vat_number", "ein", "tin",
    "user_id", "customer_id", "account_id", "person_id", "subject_id", "subscriber_id",
    // Network
    "ip", "ip_address", "client_ip", "x_forwarded_for", "remote_addr",
    // Location
    "location", "latitude", "longitude", "geo", "coordinates",
    // Demographics
    "gender", "sex", "age", "race", "ethnicity", "religion", "political_opinion",
    "nationality", "citizenship",
    // Contact
    "phone", "phone_number", "mobile", "mobile_phone", "cell_phone", "telephone",
    "email", "email_address",
    // Dates
    "dob", "date_of_birth", "birth_date", "birthday", "birth_place",
  ],
  HIPAA: [
    // Patient identity
    "patient", "patient_id", "patient_name", "patient_number",
    "medical_record_number", "mrn", "chart_number", "encounter_id",
    // Clinical
    "diagnosis", "diagnoses", "condition", "icd_code", "icd10", "snomed",
    "treatment", "procedure", "procedure_code", "cpt_code",
    "medication", "drug", "prescription", "rx", "rx_number",
    // Insurance
    "insurance_id", "insurance_number", "insurance_plan", "group_number", "policy_number",
    "member_id", "subscriber_id", "claim_number", "health_plan", "beneficiary",
    // Providers
    "provider", "provider_id", "npi", "physician", "doctor", "clinician",
    "hospital", "facility", "clinic", "lab",
  ],
  PCI_DSS: [
    // Card number
    "card_number", "pan", "primary_account_number", "account_number",
    // CVV / CVC
    "cvv", "cvc", "cvv2", "cvc2", "card_verification_value", "card_security_code",
    // Expiry
    "expiry", "exp", "exp_month", "exp_year", "expiration_date",
    "expiration_month", "expiration_year", "valid_thru",
    // Cardholder
    "card_holder", "cardholder", "card_holder_name", "name_on_card",
    // Billing
    "billing_address", "billing_zip", "billing_country",
    // Tokens & track
    "payment_token", "card_token", "vault_token",
    "track_data", "track1", "track2", "magnetic_stripe",
    // Banking
    "routing_number", "bank_account", "bank_account_number",
    "ach", "sort_code", "swift", "bic", "iban",
  ],
  SOC2: [
    // Auth headers & tokens
    "authorization", "auth_header", "bearer",
    "api_key", "x_api_key", "api_secret",
    // Secrets & keys
    "secret", "client_secret", "signing_secret", "webhook_secret",
    "private_key", "ssh_key", "rsa_key", "gpg_key", "pem_key",
    "tls_key", "ssl_key", "signing_key", "encryption_key", "master_key",
    "service_account_key", "credentials",
    // OAuth / OIDC
    "access_token", "refresh_token", "id_token", "oauth_token",
    "client_id", "client_secret", "app_id", "app_secret",
    // Session
    "session_id", "session_token", "cookie", "csrf_token",
    // Database
    "database_password", "db_password", "db_pass", "db_url",
    "database_url", "connection_string", "jdbc_url", "dsn",
  ],
};

/**
 * Regex patterns for English / US PII formats.
 * Applied automatically when this pack is included in `locales`.
 * Built-in pack ships with patterns commented out — uncomment what you need, or define your own pack.
 */
export const patterns: readonly RegExp[] = [
  // US Social Security Number: NNN-NN-NNNN
  // /\b\d{3}-\d{2}-\d{4}\b/g,

  // US phone: optional +1, mixed separators, optional parens
  // /\b(\+?1[\s.-]?)?\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}\b/g,

  // UK National Insurance number: XX NNNNNN X
  // /\b[A-CEGHJ-PR-TW-Z]{2}\d{6}[A-D]\b/gi,

  // Canadian SIN: NNN-NNN-NNN
  // /\b\d{3}-\d{3}-\d{3}\b/g,
];

export const pack: LocaleKeywordPack = {
  generalKeywords,
  profileKeywords,
  patterns
};
