// Preset KPI highlights plus the interactive SE ROI calculator. The KPI cards are shared by the
// live adapter (GET /api/events) and the standalone engine (same values as profiles/*.json), so
// the static browser build and the live FastAPI stack render identical numbers.

import type { ProfileId, RoiHighlight } from "./types";
import type { RoiInputs } from "./storage";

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

/* ---------------- SE ROI calculator ---------------- */


export const ROI_LIMITS: Record<keyof RoiInputs, { min: number; max: number; step: number }> = {
  tickets: { min: 0, max: 100_000, step: 50 },
  deflection: { min: 0, max: 100, step: 1 },
  costPerTicket: { min: 0, max: 500, step: 0.5 },
  seHoursSaved: { min: 0, max: 400, step: 1 },
  rollouts: { min: 0, max: 200, step: 1 },
};

/** Preset figures. Help Scout carries the support-deflection story, so its ticket volume leads. */
export const ROI_DEFAULTS: Record<ProfileId, RoiInputs> = {
  "ethena-compliance-saas": { tickets: 1200, deflection: 18, costPerTicket: 14, seHoursSaved: 16, rollouts: 24 },
  "helpscout-solutions-mcp": { tickets: 4800, deflection: 32, costPerTicket: 11.5, seHoursSaved: 12, rollouts: 36 },
  "doppler-secrets-onboarding": { tickets: 900, deflection: 22, costPerTicket: 19, seHoursSaved: 20, rollouts: 18 },
  "lms-hris-onboarding": { tickets: 1500, deflection: 20, costPerTicket: 12, seHoursSaved: 14, rollouts: 30 },
};

/** Coerce any typed value (empty, negative, 1e309, NaN) into the field's finite range. */
export function clampRoi(key: keyof RoiInputs, raw: number): number {
  const { min, max } = ROI_LIMITS[key];
  if (Number.isNaN(raw)) return min;
  return Math.min(max, Math.max(min, raw));
}

export interface RoiResult {
  ticketsDeflected: number;
  monthlySavings: number;
  annualSavings: number;
  hoursReclaimed: number;
}

export function computeRoi(i: RoiInputs): RoiResult {
  const tickets = clampRoi("tickets", i.tickets);
  const deflection = clampRoi("deflection", i.deflection) / 100;
  const cost = clampRoi("costPerTicket", i.costPerTicket);
  const ticketsDeflected = Math.round(tickets * deflection);
  const monthlySavings = Math.round(tickets * deflection * cost * 100) / 100;
  return {
    ticketsDeflected,
    monthlySavings,
    annualSavings: Math.round(monthlySavings * 12 * 100) / 100,
    hoursReclaimed: clampRoi("seHoursSaved", i.seHoursSaved) * clampRoi("rollouts", i.rollouts),
  };
}
