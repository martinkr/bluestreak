/**
 * French locale pack (`fr-fr`).
 * Contains only French-language field names. Add `"en-en"` alongside this pack if you also
 * need English field name coverage.
 */
import type { ComplianceProfile } from "../../types.js";
import type { LocaleKeywordPack } from "../locale-pack.js";

/** French: always redacted when this pack is active. */
export const generalKeywords: readonly string[] = [
  // Passwords
  "motdepasse", "mdp", "mot_de_passe", "code_secret", "code_dacces",
  // PINs & codes
  "pin", "numero_pin", "code_pin", "code_personnel",
  // Tokens & keys
  "cle", "cle_api", "cle_secrete", "cle_dacces",
  "jeton", "jeton_dacces", "jeton_actualisation", "jeton_session",
  // Auth
  "autorisation", "authentification",
  // Usernames
  "identifiant", "nom_utilisateur", "nomdutilisateur", "pseudonyme",
  // Session
  "session", "id_session", "identifiant_session",
  // Secrets
  "secret", "identifiants",
];

/** French compliance profile keywords — French-language field names only. */
export const profileKeywords: Readonly<Record<ComplianceProfile, readonly string[]>> = {
  GDPR: [
    // Names
    "prenom", "deuxieme_prenom", "nom", "nomdefamille", "nom_de_famille",
    "nomdenaissance", "nom_de_naissance", "nomcomplet", "nom_complet",
    "nom_affiche",
    // Username
    "identifiant", "nom_utilisateur", "pseudonyme",
    // Address
    "adresse", "rue", "numero_voie", "complement_adresse", "lieudit",
    "ville", "commune", "arrondissement",
    "departement", "region", "codepostal", "code_postal", "pays",
    // Contact
    "telephone", "numero_telephone", "telephone_portable", "portable",
    "telephone_fixe", "fax",
    "courriel", "adresse_courriel", "adresse_email", "adresse_electronique",
    // Dates & demographics
    "datedenaissance", "date_de_naissance", "datenaissance",
    "lieudenaissance", "lieu_de_naissance", "age",
    "nationalite", "citoyennete", "sexe", "genre",
    "religion", "opinion_politique",
    // Identifiers
    "numerocni", "numero_cni", "carteidentite", "carte_identite",
    "passeport", "numero_passeport",
    "permis_conduire", "numero_permis",
    "numerosecu", "nirpp", "numero_securite_sociale", "numero_ss",
    "numero_client", "id_client", "numero_adherent",
    // Banking
    "iban", "bic", "rib", "domiciliation", "codeguichet",
    "numero_compte", "coordonnesbancaires", "coordonnees_bancaires",
    // Location
    "localisation", "position", "latitude", "longitude",
    "coordonnees", "geolocalisation",
  ],
  HIPAA: [
    // Patient identity
    "patient", "id_patient", "nom_patient", "numero_patient",
    "dossiermedical", "dossier_medical", "numerodossier", "numero_dossier",
    "numero_dossier_medical", "numero_sejour",
    // Clinical
    "diagnostic", "diagnostique", "maladie", "affection", "pathologie",
    "code_cim", "code_diagnostique",
    "traitement", "acte_medical", "code_acte",
    "medicament", "specialite_pharmaceutique", "ordonnance", "prescription",
    "numero_ordonnance",
    // Insurance
    "numerosecu", "numero_assure", "numero_ss",
    "assurancemaladie", "assurance_maladie", "mutuelle", "organisme_assurance",
    "cartevitale", "carte_vitale", "numero_cartevitale",
    "numero_adherent", "numero_contrat",
    // Providers
    "medecin", "id_medecin", "numero_rpps", "numero_adeli",
    "hopital", "clinique", "etablissement", "numero_finess",
    "cabinet_medical",
  ],
  PCI_DSS: [
    // Card number
    "numerocarte", "numero_carte", "numero_de_carte",
    // Card type
    "carte", "cartecredit", "carte_credit",
    "cartedebit", "carte_debit", "cartebancaire", "carte_bancaire",
    "carte_prepayee",
    // CVV / PIN
    "codecvv", "code_cvv", "codepin", "code_pin",
    "code_securite", "cryptogramme_visuel",
    // Expiry
    "dateexpiration", "date_expiration", "datevalidite", "date_validite",
    "moisexpiration", "mois_expiration", "anneeexpiration", "annee_expiration",
    // Cardholder
    "titulaire", "titulairecarte", "titulaire_carte", "nomtitulaire", "nom_titulaire",
    // Billing
    "adressefacturation", "adresse_facturation",
    // Banking
    "iban", "bic", "rib", "coordonnees_bancaires",
  ],
  SOC2: [
    // Auth
    "entete_autorisation", "jeton_porteur", "cle_api",
    // Keys & secrets
    "secret", "cle_secrete", "cleprivee", "cle_privee",
    "cle_signature", "cle_chiffrement", "cle_principale",
    "identifiants_service",
    // Tokens
    "jetondacces", "jeton_dacces", "jeton_actualisation",
    "jeton_identite", "secret_client", "id_application", "secret_application",
    // Session
    "id_session", "identifiant_session", "jeton_session",
    // Database
    "motdepasse_base_donnees", "mot_de_passe_bdd",
    "chaine_connexion", "url_base_donnees",
    "identifiants",
  ],
};

/**
 * Regex patterns for French PII formats.
 * Applied automatically when this pack is included in `locales`.
 * Built-in pack ships with patterns commented out — uncomment what you need, or define your own pack.
 */
export const patterns: readonly RegExp[] = [
  // French INSEE / NIR (numéro de sécurité sociale): 13 digits + 2-digit key
  // /\b[12]\d{2}(?:0[1-9]|1[0-2]|[2-9]\d)\d{2}\d{3}\d{3}\d{2}\b/g,

  // French IBAN: FR + 2 check digits + 23 alphanumerics
  // /\bFR\d{2}[0-9A-Z]{23}\b/g,

  // French phone: +33 / 0033 / leading 0, then non-zero digit, 8 more digits
  // /\b(\+33|0033|0)[1-9]\d{8}\b/g,

  // French SIRET (14 digits): possibly noisy — consider combining with field-name context
  // /\b\d{14}\b/g,

  // French SIREN (9 digits): subset of SIRET — even noisier, use with care
  // /\b\d{9}\b/g,
];

export const pack: LocaleKeywordPack = {
  generalKeywords,
  profileKeywords,
  patterns
};
