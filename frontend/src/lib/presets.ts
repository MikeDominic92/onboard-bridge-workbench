// Per-preset faceplate copy: one plain-English LCD sentence and the single golden-path commit key.

import type { BenchMode } from "./storage";
import type { AlertKind, ProfileId } from "./types";

export interface PresetFace {
  sentence: string;
  commit: { label: string; kind: AlertKind; sampleId: string; fault: string; mode: BenchMode };
  csvPrefix: string;
}

export const PRESET_FACE: Record<ProfileId, PresetFace> = {
  "ethena-compliance-saas": {
    sentence: "Okta signing cert expired 2026-11-30; sign-ins blocked.",
    commit: { label: "diagnose expired okta cert", kind: "saml", sampleId: "saml-eth-cert-expired", fault: "CERT_EXPIRED", mode: "saml" },
    csvPrefix: "WD-",
  },
  "helpscout-solutions-mcp": {
    sentence: "Inbox webhook 401: HMAC mismatch.",
    commit: { label: "verify failing inbox webhook", kind: "webhook", sampleId: "wh-hs-401", fault: "HMAC_SIGNATURE_MISMATCH", mode: "webhook" },
    csvPrefix: "BHR-",
  },
  "doppler-secrets-onboarding": {
    sentence: "Terminated user still active in SCIM groups.",
    commit: { label: "trace orphaned scim user", kind: "scim", sampleId: "scim-dop-orphan", fault: "ORPHANED_DEPROVISIONED_USER", mode: "scim" },
    csvPrefix: "RIP-",
  },
  "lms-hris-onboarding": {
    sentence: "OneLogin clock skew > 300 s; sign-ins fail.",
    commit: { label: "diagnose idp clock skew", kind: "saml", sampleId: "saml-lms-skew", fault: "CLOCK_SKEW_EXCEEDED", mode: "saml" },
    csvPrefix: "UKG-",
  },
};

export function modeForKind(kind: AlertKind): BenchMode {
  return kind === "webhook" ? "webhook" : kind;
}
