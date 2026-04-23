import { describe, expect, it } from "vitest";
import type { ComplianceProfile } from "../src/types.js";
import { pack as packDeDe } from "../src/locale/de-de/index.js";
import { pack as packEnEn } from "../src/locale/en-en/index.js";
import { pack as packEsEs } from "../src/locale/es-es/index.js";
import { pack as packFrFr } from "../src/locale/fr-fr/index.js";

describe("locale profileKeywords (compliance lists)", () => {
  it.each(["GDPR", "HIPAA", "PCI_DSS", "SOC2"] as const)("en-en has non-empty %s list", (profile: ComplianceProfile) => {
    expect(packEnEn.profileKeywords[profile].length).toBeGreaterThan(0);
  });

  it("en-en GDPR includes common PII field names", () => {
    expect(packEnEn.profileKeywords.GDPR).toContain("name");
    expect(packEnEn.profileKeywords.GDPR).toContain("customer_id");
  });

  it("non-en locales contain only their own language — no English field names", () => {
    // German GDPR: German names only, no English equivalents
    expect(packDeDe.profileKeywords.GDPR).toContain("vorname");
    expect(packDeDe.profileKeywords.GDPR).toContain("nachname");
    expect(packDeDe.profileKeywords.GDPR).toContain("postleitzahl");
    expect(packDeDe.profileKeywords.GDPR).not.toContain("name");
    expect(packDeDe.profileKeywords.GDPR).not.toContain("user_id");
    expect(packDeDe.profileKeywords.GDPR).not.toContain("postal_code");

    // Spanish HIPAA: Spanish names only
    expect(packEsEs.profileKeywords.HIPAA).toContain("paciente");
    expect(packEsEs.profileKeywords.HIPAA).toContain("diagnostico");
    expect(packEsEs.profileKeywords.HIPAA).not.toContain("mrn");
    expect(packEsEs.profileKeywords.HIPAA).not.toContain("diagnosis");

    // French PCI_DSS: French names only
    expect(packFrFr.profileKeywords.PCI_DSS).toContain("numerocarte");
    expect(packFrFr.profileKeywords.PCI_DSS).toContain("titulaire");
    expect(packFrFr.profileKeywords.PCI_DSS).not.toContain("pan");
    expect(packFrFr.profileKeywords.PCI_DSS).not.toContain("card_number");
  });
});
