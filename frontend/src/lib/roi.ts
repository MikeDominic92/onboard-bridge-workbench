// 3-up ROI cards for the Health Queue. Each subtitle describes the impact behind its own metric,
// so the SAML card talks about SAML, the SCIM card about SCIM/HRIS, the webhook card about replay.
// Shared by the live adapter (KPIs from GET /api/events) and the standalone engine (same values
// as profiles/*.json), so a static preview and the live FastAPI render identical cards.

import type { ProfileId, RoiHighlight } from "./types";

export type RoiKpis = Partial<Record<RoiKpiKey, number>>;
type RoiKpiKey = "saml_health_pct" | "scim_sync_rate_pct" | "webhook_delivery_pct";

export const ROI_CARDS: ReadonlyArray<{ key: RoiKpiKey; label: string; detail: string }> = [
  { key: "saml_health_pct", label: "SAML health", detail: "Isolates expired X.509 certs and ACS drift in under 2 minutes" },
  { key: "scim_sync_rate_pct", label: "SCIM sync rate", detail: "Catches 409 duplicate externalId and orphan deprovisions before launch" },
  { key: "webhook_delivery_pct", label: "Webhook delivery", detail: "Verifies HMAC-SHA256 and exports a scrubbed 20-line Python repro" },
];

/** Mirrors the `kpis` block of profiles/<id>.json for the standalone (no backend) engine. */
export const PRESET_KPIS: Record<ProfileId, Required<RoiKpis>> = {
  "ethena-compliance-saas": { saml_health_pct: 91.4, scim_sync_rate_pct: 96.2, webhook_delivery_pct: 88.7 },
  "helpscout-solutions-mcp": { saml_health_pct: 97.8, scim_sync_rate_pct: 94.5, webhook_delivery_pct: 82.3 },
  "doppler-secrets-onboarding": { saml_health_pct: 89.6, scim_sync_rate_pct: 92.1, webhook_delivery_pct: 95.4 },
  "lms-hris-onboarding": { saml_health_pct: 93.2, scim_sync_rate_pct: 87.9, webhook_delivery_pct: 90.6 },
};

export function roiCards(kpis: Record<string, unknown>): RoiHighlight[] {
  return ROI_CARDS.filter(({ key }) => typeof kpis[key] === "number").map(({ key, label, detail }) => ({
    label,
    value: `${(kpis[key] as number).toFixed(1)}%`,
    detail,
  }));
}
