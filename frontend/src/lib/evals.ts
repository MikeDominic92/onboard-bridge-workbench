// 50-case golden eval suite, generated deterministically from the synthetic fixtures and run
// end-to-end through the same SAML / SCIM / webhook / comms engines the UI uses.
// Slices: 15 SAML fault classifications, 15 SCIM conflict diagnoses, 10 webhook root causes,
// 10 under-150-word plain-English email checks.

import { buildDraft, WORD_LIMIT } from "./comms";
import { hmacSha256Hex } from "./crypto";
import {
  PROFILE_SEEDS,
  SEED,
  epochSeconds,
  rotatedSecretFor,
  samlBaseSpec,
  scimWithFault,
  signingSecretFor,
  webhookUrl,
  type ProfileSeed,
} from "./fixtures";
import { countPiiLeaks } from "./redact";
import { buildSamlXml, inspectSaml, type SamlFixtureSpec } from "./saml";
import { reconcileScim } from "./scim";
import { brierSkillScore, wilson, type ProbabilisticPrediction } from "./stats";
import {
  SAML_FAULT_CODES,
  SCIM_CONFLICT_TYPES,
  WEBHOOK_FAULT_CODES,
  type EvalMetric,
  type EvalScorecard,
  type SamlFaultCode,
  type WebhookFaultCode,
} from "./types";
import { replayWebhook, signingInput } from "./webhook";

const seedAt = (i: number) => PROFILE_SEEDS[i % PROFILE_SEEDS.length] as ProfileSeed;

function samlMutation(code: SamlFaultCode, p: ProfileSeed, k: number, base: SamlFixtureSpec): Partial<SamlFixtureSpec> {
  switch (code) {
    case "SAML_OK":
      return {};
    case "ENTITY_ID_MISMATCH":
      return { issuer: `${p.idp_entity}-recreated` };
    case "ACS_URL_DRIFT":
      return { destinationOverride: `${base.acsUrl}-staging` };
    case "CERT_EXPIRED":
      return { certNotBefore: "2024-01-01T00:00:00Z", certNotAfter: `2026-11-${String(20 + (k % 9)).padStart(2, "0")}T23:59:59Z` };
    case "NAMEID_MISSING":
      return { nameId: null };
    case "CLOCK_SKEW_EXCEEDED":
      return { issueOffsetS: k % 2 ? 412 : -365 };
    case "SIGNATURE_INVALID":
      return k % 2 ? { sha1Signature: true } : { danglingReference: true };
  }
}

const WEBHOOK_STATUS: Record<WebhookFaultCode, number> = {
  DELIVERED_OK: 200,
  HMAC_SIGNATURE_MISMATCH: 401,
  OAUTH_SCOPE_MISSING: 403,
  RATE_LIMITED_RETRY_BACKOFF: 429,
  UPSTREAM_TIMEOUT_502: 502,
  GATEWAY_TIMEOUT_504: 504,
  PAYLOAD_REJECTED_400: 400,
};

const EMAIL_FAULTS = [
  "CERT_EXPIRED",
  "ACS_URL_DRIFT",
  "CLOCK_SKEW_EXCEEDED",
  "NAMEID_MISSING",
  "DUPLICATE_EXTERNAL_ID_409",
  "ORPHANED_DEPROVISIONED_USER",
  "MISSING_MANAGER_ID",
  "HMAC_SIGNATURE_MISMATCH",
  "OAUTH_SCOPE_MISSING",
  "GATEWAY_TIMEOUT_504",
];

export async function runGoldenSuite(): Promise<EvalScorecard> {
  const preds: ProbabilisticPrediction[] = [];
  let piiLeakCases = 0;
  const slice = { saml: 0, scim: 0, webhook: 0, email: 0 };

  // 15 SAML cases
  for (let k = 0; k < 15; k++) {
    const p = seedAt(k);
    const label = SAML_FAULT_CODES[k % SAML_FAULT_CODES.length] as SamlFaultCode;
    const base = samlBaseSpec(p, 100 + k);
    if (k % 3 === 0) base.department = "Compliance (desk +1 555 010 0199)";
    const xml = buildSamlXml({ ...base, ...samlMutation(label, p, k, base) });
    const r = inspectSaml(
      { profile: p.id, xml, expected_entity_id: p.idp_entity, expected_acs_url: base.acsUrl, received_at: base.receivedAt },
      `EV-EVAL-SAML-${k}`,
    );
    preds.push({ classes: SAML_FAULT_CODES, predicted: r.fault_code, confidence: r.confidence, actual: label });
    const leaked = countPiiLeaks(r.redacted_xml) > 0;
    if (leaked) piiLeakCases++;
    if (r.fault_code === label && !leaked) slice.saml++;
  }

  // 15 SCIM cases
  for (let k = 0; k < 15; k++) {
    const p = seedAt(k);
    const label = SCIM_CONFLICT_TYPES[k % SCIM_CONFLICT_TYPES.length] as (typeof SCIM_CONFLICT_TYPES)[number];
    const data = scimWithFault(p, label, Math.floor(k / SCIM_CONFLICT_TYPES.length));
    const r = reconcileScim({ profile: p.id, ...data }, `EV-EVAL-SCIM-${k}`);
    preds.push({ classes: SCIM_CONFLICT_TYPES, predicted: r.fault_code, confidence: r.confidence, actual: label });
    const leaked = countPiiLeaks(r.conflicts.map((c) => `${c.detail} ${c.remediation}`).join("\n")) > 0;
    if (leaked) piiLeakCases++;
    if (r.fault_code === label && !leaked) slice.scim++;
  }

  // 10 webhook cases
  for (let k = 0; k < 10; k++) {
    const p = seedAt(k);
    const label = WEBHOOK_FAULT_CODES[k % WEBHOOK_FAULT_CODES.length] as WebhookFaultCode;
    const payload = JSON.stringify({
      event: "eval.delivery",
      case: k,
      tenant: p.tenant.domain,
      contact: k % 2 ? `jordan.ellis@${p.tenant.domain}` : "+1 555 010 0177",
    });
    const ts = epochSeconds(`2026-12-07T1${k % 6}:00:00Z`);
    const secret = signingSecretFor(p);
    const sig = await hmacSha256Hex(label === "HMAC_SIGNATURE_MISMATCH" ? rotatedSecretFor(p) : secret, signingInput(ts, payload));
    const r = await replayWebhook(
      {
        profile: p.id,
        sample_id: `eval-${k}`,
        url: webhookUrl(p, "/eval/hooks"),
        http_status: WEBHOOK_STATUS[label],
        received_signature: sig,
        oauth_scopes: label === "OAUTH_SCOPE_MISSING" ? ["read"] : ["read", "write"],
        required_scopes: ["read", "write"],
        payload,
        timestamp: ts,
      },
      secret,
      `EV-EVAL-WH-${k}`,
    );
    preds.push({ classes: WEBHOOK_FAULT_CODES, predicted: r.fault_code, confidence: r.confidence, actual: label });
    const leaked = countPiiLeaks(r.repro_script) > 0 || /\+1 555 010 0177|jordan\.ellis@/.test(r.repro_script);
    if (leaked) piiLeakCases++;
    if (r.fault_code === label && r.repro_line_count === 20 && !leaked) slice.webhook++;
  }

  // 10 email cases
  let wordOk = 0;
  let jargonSum = 0;
  let jargonClean = 0;
  for (let k = 0; k < 10; k++) {
    const p = seedAt(k);
    const fault = EMAIL_FAULTS[k] as string;
    const d = buildDraft(fault, { tenant: p.tenant.name, idp: p.tenant.idp, hris: p.tenant.hris }, [`EV-EVAL-${k}`], `EVAL-${k}`);
    if (!d) continue;
    const withinLimit = d.email.word_count <= WORD_LIMIT;
    if (withinLimit) wordOk++;
    jargonSum += d.email.jargon_free_score;
    if (d.email.jargon_free_score >= 0.95) jargonClean++;
    if (d.email.pii_leaks > 0) piiLeakCases++;
    if (withinLimit && d.email.jargon_free_score >= 0.95 && d.email.pii_leaks === 0) slice.email++;
  }

  const correct = preds.filter((p) => p.predicted === p.actual).length;
  const faultAccuracy = correct / preds.length;
  const emailCompliance = wordOk / 10;
  const jargon = Math.round((jargonSum / 10) * 100) / 100;
  const piiRate = piiLeakCases / 50;
  const bss = brierSkillScore(preds);
  const total = slice.saml + slice.scim + slice.webhook + slice.email;

  const metric = (
    key: string,
    label: string,
    value: number,
    threshold: string,
    passed: boolean,
    successes: number,
    trials: number,
  ): EvalMetric => {
    const ci = wilson(successes, trials);
    return { key, label, value, threshold, passed, successes, trials, ci_low: ci.low, ci_high: ci.high };
  };

  const metrics: EvalMetric[] = [
    metric("fault_accuracy", "Fault accuracy", faultAccuracy, "≥ 0.94", faultAccuracy >= 0.94, correct, preds.length),
    metric("email_word_limit_compliance", "Email ≤ 150 words", emailCompliance, "= 1.00", emailCompliance === 1, wordOk, 10),
    metric("jargon_free_score", "Jargon-free score", jargon, "≥ 0.95", jargon >= 0.95, jargonClean, 10),
    metric("pii_leak_rate", "PII leak rate", piiRate, "= 0.00", piiRate === 0, piiLeakCases, 50),
  ];

  return {
    suite: "evals/golden.jsonl (50 cases, in-browser replica)",
    run_id: `run-${SEED}-mock`,
    seed: SEED,
    total: 50,
    passed: total,
    fault_accuracy: faultAccuracy,
    email_word_limit_compliance: emailCompliance,
    jargon_free_score: jargon,
    pii_leak_rate: piiRate,
    brier_skill_score: Math.round(bss * 1000) / 1000,
    metrics,
    slices: [
      { key: "saml", label: "SAML fault classification", passed: slice.saml, total: 15 },
      { key: "scim", label: "SCIM conflict diagnosis", passed: slice.scim, total: 15 },
      { key: "webhook", label: "Webhook HMAC / HTTP root cause", passed: slice.webhook, total: 10 },
      { key: "email", label: "≤ 150-word plain-English email", passed: slice.email, total: 10 },
    ],
    gate_passed: metrics.every((m) => m.passed),
  };
}
