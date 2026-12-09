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
    sentence: "Every Okta sign-in is rejected: the IdP signing certificate expired on 2026-11-30.",
    commit: { label: "diagnose expired okta cert", kind: "saml", sampleId: "saml-eth-cert-expired", fault: "CERT_EXPIRED", mode: "saml" },
    csvPrefix: "WD-",
  },
  "helpscout-solutions-mcp": {
    sentence: "Inbox webhook deliveries return 401: the HMAC signature no longer matches the shared secret.",
    commit: { label: "verify failing inbox webhook", kind: "webhook", sampleId: "wh-hs-401", fault: "HMAC_SIGNATURE_MISMATCH", mode: "webhook" },
    csvPrefix: "BHR-",
  },
  "doppler-secrets-onboarding": {
    sentence: "A user terminated in Rippling is still active in SCIM and keeps group access.",
    commit: { label: "trace orphaned scim user", kind: "scim", sampleId: "scim-dop-orphan", fault: "ORPHANED_DEPROVISIONED_USER", mode: "scim" },
    csvPrefix: "RIP-",
  },
  "lms-hris-onboarding": {
    sentence: "OneLogin assertions arrive outside the 300 second clock window, so sign-ins fail at random.",
    commit: { label: "diagnose idp clock skew", kind: "saml", sampleId: "saml-lms-skew", fault: "CLOCK_SKEW_EXCEEDED", mode: "saml" },
    csvPrefix: "UKG-",
  },
};

export function modeForKind(kind: AlertKind): BenchMode {
  return kind === "webhook" ? "webhook" : kind;
}
