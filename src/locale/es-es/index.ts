/**
 * Spanish locale pack (`es-es`).
 * Contains only Spanish-language field names. Add `"en-en"` alongside this pack if you also
 * need English field name coverage.
 */
import type { ComplianceProfile } from "../../types.js";
import type { LocaleKeywordPack } from "../locale-pack.js";

/** Spanish: always redacted when this pack is active. */
export const generalKeywords: readonly string[] = [
  // Passwords
  "contrasena", "clave", "clave_acceso", "codigo_acceso", "codigo_secreto",
  // PINs & codes
  "pin", "numero_pin", "codigo_pin", "clave_pin",
  // Tokens & keys
  "llave", "clave_secreta", "llave_secreta", "llave_api",
  "token_acceso", "token_actualizacion", "token_sesion",
  // Auth
  "autorizacion", "autenticacion",
  // Usernames
  "usuario", "nombre_usuario", "nombre_de_usuario", "login",
  // Session
  "sesion", "id_sesion",
  // Secrets
  "secreto", "credencial", "credenciales",
];

/** Spanish compliance profile keywords — Spanish-language field names only. */
export const profileKeywords: Readonly<Record<ComplianceProfile, readonly string[]>> = {
  GDPR: [
    // Names
    "nombre", "primer_nombre", "segundo_nombre", "apellido", "apellidos",
    "apellido_paterno", "apellido_materno", "nombre_completo",
    "nombre_mostrar",
    // Username
    "usuario", "nombre_usuario", "apodo",
    // Address
    "direccion", "calle", "numero", "piso", "puerta", "escalera",
    "ciudad", "municipio", "localidad", "provincia",
    "comunidad_autonoma", "region", "codigo_postal", "pais",
    // Contact
    "telefono", "telefono_movil", "movil", "celular",
    "telefono_fijo", "fax",
    "correo", "correo_electronico", "direccion_correo",
    // Dates & demographics
    "fecha_nacimiento", "lugar_nacimiento", "edad",
    "nacionalidad", "ciudadania", "sexo", "genero",
    "religion", "ideologia_politica",
    // Identifiers
    "dni", "nif", "nie", "pasaporte", "numero_pasaporte",
    "carnet_conducir", "numero_carnet",
    "numero_seguridad_social", "nss", "numero_afiliado",
    "numero_cliente", "id_cliente", "numero_socio",
    // Banking
    "iban", "bic", "numero_cuenta", "entidad", "sucursal",
    "cuenta_bancaria", "ccc",
    // Location
    "ubicacion", "latitud", "longitud", "coordenadas", "geolocalizacion",
  ],
  HIPAA: [
    // Patient identity
    "paciente", "id_paciente", "nombre_paciente", "numero_paciente",
    "historia_clinica", "numero_historia", "expediente_medico",
    "numero_expediente", "numero_caso",
    // Clinical
    "diagnostico", "enfermedad", "afeccion", "patologia", "codigo_diagnostico",
    "tratamiento", "procedimiento", "codigo_procedimiento",
    "medicamento", "farmaco", "receta", "prescripcion", "numero_receta",
    // Insurance
    "numero_seguro", "numero_asegurado", "poliza", "numero_poliza",
    "aseguradora", "seguro_medico", "seguro_salud", "tarjeta_sanitaria",
    "numero_tarjeta_sanitaria", "mutua",
    // Providers
    "medico", "id_medico", "medico_tratante", "especialista",
    "hospital", "clinica", "centro_salud", "consulta",
  ],
  PCI_DSS: [
    // Card number
    "numero_tarjeta", "numero_cuenta_tarjeta",
    // Card type
    "tarjeta", "tarjeta_credito", "tarjeta_debito",
    "tarjeta_prepago", "tarjeta_bancaria",
    // CVV / PIN
    "codigo_seguridad", "codigo_verificacion", "codigo_cvv",
    "pin_tarjeta",
    // Expiry
    "fecha_caducidad", "fecha_vencimiento", "fecha_expiracion",
    "mes_caducidad", "anyo_caducidad", "mes_vencimiento", "anyo_vencimiento",
    // Cardholder
    "titular", "titular_tarjeta", "nombre_titular",
    // Billing
    "direccion_facturacion",
    // Banking
    "iban", "bic", "numero_cuenta", "cuenta_bancaria",
  ],
  SOC2: [
    // Auth
    "cabecera_autorizacion", "token_portador", "clave_api",
    // Keys & secrets
    "secreto", "clave_secreta", "clave_privada",
    "clave_firma", "clave_cifrado", "clave_maestra",
    "credenciales_servicio",
    // Tokens
    "token_acceso", "token_actualizacion", "token_identidad",
    "secreto_cliente", "id_aplicacion", "secreto_aplicacion",
    // Session
    "id_sesion", "token_sesion",
    // Database
    "contrasena_base_datos", "cadena_conexion", "url_base_datos",
    "credenciales",
  ],
};

/**
 * Regex patterns for Spanish PII formats.
 * Applied automatically when this pack is included in `locales`.
 * Built-in pack ships with patterns commented out — uncomment what you need, or define your own pack.
 */
export const patterns: readonly RegExp[] = [
  // Spanish DNI: 8 digits + control letter (not I, O, U)
  // /\b\d{8}[A-HJ-NP-TV-Z]\b/g,

  // Spanish NIE (foreign resident): X/Y/Z + 7 digits + control letter
  // /\b[XYZ]\d{7}[A-HJ-NP-TV-Z]\b/g,

  // Spanish phone: optional +34 / 0034, then mobile (6/7) or landline (8/9), 8 more digits
  // /\b(\+34|0034)?[6-9]\d{8}\b/g,

  // Spanish IBAN: ES + 2 check digits + 20 digits
  // /\bES\d{2}[0-9]{20}\b/g,

  // Spanish NSS (Número de Seguridad Social): 12 digits
  // /\b\d{2}[\s/]?\d{8}[\s/]?\d{2}\b/g,
];

export const pack: LocaleKeywordPack = {
  generalKeywords,
  profileKeywords,
  patterns
};
