/**
 * German locale pack (`de-de`).
 * Contains only German-language field names. Add `"en-en"` alongside this pack if you also
 * need English field name coverage.
 */
import type { ComplianceProfile } from "../../types.js";
import type { LocaleKeywordPack } from "../locale-pack.js";

/** German: always redacted when this pack is active. */
export const generalKeywords: readonly string[] = [
  // Passwords
  "passwort", "kennwort", "geheimwort", "zugangswort",
  // PINs & codes
  "pin", "geheimzahl", "geheimcode", "zugangscode", "sicherheitscode",
  // Tokens & keys
  "schluessel", "geheimschluessel", "zugriffsschluessel", "sicherheitsschluessel",
  "zugriffstoken", "aktualisierungstoken", "sitzungsschluessel",
  // Auth
  "authentifizierung", "berechtigung",
  // Usernames
  "benutzername", "nutzername", "anmeldename", "loginname",
  // Session
  "sitzung", "sitzungskennung",
  // Card codes
  "pruefziffer", "pruefnummer", "geheimnis",
];

/** German compliance profile keywords — German-language field names only. */
export const profileKeywords: Readonly<Record<ComplianceProfile, readonly string[]>> = {
  GDPR: [
    // Names
    "vorname", "zweitervorname", "nachname", "familienname", "geburtsname",
    "anzeigename", "vollstaendigername", "vollstaendiger_name",
    // Username
    "benutzername", "nutzername", "anmeldename",
    // Address
    "adresse", "anschrift", "strasse", "strassenname", "hausnummer",
    "adresszusatz", "wohnort", "ort", "stadt", "gemeinde",
    "bundesland", "landkreis", "postleitzahl", "plz", "land",
    // Contact
    "telefon", "telefonnummer", "mobilnummer", "handynummer",
    "festnetznummer", "faxnummer",
    "emailadresse", "mailadresse", "elektronischepost",
    // Dates & demographics
    "geburtsdatum", "geburtstag", "geburtsort", "geburtsland",
    "alter", "nationalitaet", "staatsangehoerigkeit",
    "geschlecht", "religion", "weltanschauung",
    // Identifiers
    "personalausweis", "ausweisnummer", "reisepassnummer",
    "fuehrerscheinnummer", "sozialversicherungsnummer", "rentenversicherungsnummer",
    "steuerid", "steueridentifikationsnummer", "steuernummer", "umsatzsteuerid",
    "kundennummer", "mitgliedsnummer", "benutzernummer", "kundenkonto",
    // Banking
    "iban", "bic", "bankleitzahl", "kontonummer", "bankverbindung",
    // Location
    "standort", "breitengrad", "laengengrad", "geokoordinaten",
    "ipадрес",
  ],
  HIPAA: [
    // Patient identity
    "patientenid", "patientennummer", "patientenname",
    "krankenaktenummer", "behandlungsnummer", "fallnummer",
    // Clinical
    "diagnose", "erkrankung", "krankheit", "befund", "icd_code",
    "behandlung", "therapie", "eingriff", "operationscode",
    "medikament", "arzneimittel", "rezept", "verordnung", "medikation",
    // Insurance
    "versicherungsnummer", "krankenkassennummer", "krankenkasse",
    "versicherter", "mitgliedsnummer", "versicherungsvertrag",
    "kassenpatient", "privatpatient", "pflegestufe",
    // Providers
    "arzt", "arztid", "behandler", "arztpraxis", "betriebsstaettennummer",
    "krankenhaus", "klinik", "pflegeheim", "einrichtung", "leistungserbringer",
  ],
  PCI_DSS: [
    // Card number
    "kartennummer", "kreditkartennummer", "kontonummer",
    // Card type
    "karte", "kreditkarte", "debitkarte", "ec_karte", "girokarte", "prepaidkarte",
    // CVV / PIN
    "pruefnummer", "pruefziffer", "kartenprüfnummer", "sicherheitscode",
    "kartenpin",
    // Expiry
    "ablaufdatum", "gueltigbisdatum", "gueltig_bis",
    "gueltigkeitsmonat", "gueltigkeitsjahr",
    // Cardholder
    "karteninhaber", "kartenhalter", "kontoinhaber", "kartennameinhaber",
    // Billing
    "rechnungsadresse", "rechnungsanschrift",
    // Banking
    "iban", "bic", "bankverbindung",
  ],
  SOC2: [
    // Auth
    "autorisierungsheader", "traegertoken", "zugriffsschluessel",
    // Keys & secrets
    "geheimschluessel", "privater_schluessel", "signaturschluessel",
    "verschluesselungsschluessel", "hauptschluessel", "dienstkontokey",
    // Tokens
    "zugriffstoken", "aktualisierungstoken", "identitaetstoken",
    "anwendungsgeheimnis", "anwendungsschluessel",
    // Session
    "sitzungskennung", "sitzungstoken", "sitzungsid",
    // Database
    "datenbankpasswort", "verbindungszeichenkette", "datenbankurl",
    "anmeldedaten",
  ],
};

/**
 * Regex patterns for German PII formats.
 * Applied automatically when this pack is included in `locales`.
 * Built-in pack ships with patterns commented out — uncomment what you need, or define your own pack.
 */
export const patterns: readonly RegExp[] = [
  // Steueridentifikationsnummer: 11 digits, optionally space-grouped
  // /\b\d{2}\s?\d{3}\s?\d{3}\s?\d{3}\b/g,

  // German IBAN: DE + 2 check digits + 18 digits
  // /\bDE\d{2}[0-9]{18}\b/g,

  // German mobile phone: +49 / 0049 / leading 0, then 15x / 16x / 17x, 8–10 more digits
  // /\b(\+49|0049|0)1[5-7]\d{8,10}\b/g,

  // German landline: +49 / 0049 / leading 0, area code 2–5 digits, subscriber 3–8 digits
  // /\b(\+49|0049|0)\d{2,5}[\s.-]?\d{3,8}\b/g,
];

export const pack: LocaleKeywordPack = {
  generalKeywords,
  profileKeywords,
  patterns
};
