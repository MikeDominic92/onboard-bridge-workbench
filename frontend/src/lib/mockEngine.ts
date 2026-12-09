// Standalone in-browser engine: a deterministic TypeScript replica of every /api/* endpoint.
// Used automatically when no FastAPI backend answers (e.g. static Netlify draft previews).

import { buildDraft, countWords, KNOWN_FAULTS, WORD_LIMIT } from "./comms";
import { hmacSha256Hex, sha256Hex } from "./crypto";
import { runGoldenSuite } from "./evals";
import {
  PROFILE_SEEDS,
  SEED,
  epochSeconds,
  getSeed,
  rotatedSecretFor,
  seededTriageLatencyS,
  samlBaseSpec,
  scimWithFault,
  signingSecretFor,
  webhookUrl,
  type ProfileSeed,
} from "./fixtures";
import { ReceiptLedger } from "./ledger";
import { vaultDrafts, vaultPutDraft, vaultPutReceipts, vaultReceipts, vaultReplace, wipeVault, type StoredDraft } from "./storage";
import { trace } from "./trace";
import { PRESET_KPIS, roiCards } from "./roi";
import { countPiiLeaks } from "./redact";
import { buildSamlXml, DEMO_NOW, inspectSaml, SamlParseError } from "./saml";
import { reconcileScim } from "./scim";
import {
  ApiPolicyError,
  type AlertEvent,
  type CommsApproveRequest,
  type CommsApproveResult,
  type CommsDraftRequest,
  type CommsDraftResult,
  type EvalScorecard,
  type EventsResponse,
  type HealthResponse,
  type Profile,
  type ProfileId,
  type Receipt,
  type ReceiptVerifyResult,
  type ResetResult,
  type SamlInspectRequest,
  type SamlInspectResult,
  type ScimReconcileRequest,
  type ScimReconcileResult,
  type TenantSummary,
  type WebhookReplayRequest,
  type WebhookReplayResult,
} from "./types";
import { replayWebhook, SIGNING_SCHEME, signingInput } from "./webhook";

const TAGS: Record<ProfileId, string> = {
  "ethena-compliance-saas": "ETH",
  "helpscout-solutions-mcp": "HS",
  "doppler-secrets-onboarding": "DOP",
  "lms-hris-onboarding": "LMS",
};

const SEEDED_APPROVALS: Record<ProfileId, number> = {
  "ethena-compliance-saas": 2,
  "helpscout-solutions-mcp": 1,
  "doppler-secrets-onboarding": 2,
  "lms-hris-onboarding": 1,
};

const tagOf = (id: string) => TAGS[id as ProfileId] ?? "GEN";

async function shortHash(input: string): Promise<string> {
  return (await sha256Hex(input)).slice(0, 8).toUpperCase();
}

async function materializeProfile(p: ProfileSeed): Promise<Profile> {
  const acs = samlBaseSpec(p).acsUrl;
  const webhook = await Promise.all(
    p.webhooks.map(async (w) => {
      const payload = JSON.stringify(w.payload);
      const timestamp = epochSeconds(w.at);
      const secret = w.signature_mode === "valid" ? signingSecretFor(p) : rotatedSecretFor(p);
      return {
        id: w.id,
        label: w.label,
        expected_fault: w.fault,
        url: webhookUrl(p, w.path),
        http_status: w.http_status,
        // Same scheme as the live backend: "sha256=" + HMAC-SHA256 over the canonical JSON body.
        received_signature: `sha256=${await hmacSha256Hex(secret, signingInput(payload))}`,
        signing_secret: signingSecretFor(p),
        oauth_scopes: w.oauth_scopes,
        required_scopes: w.required_scopes,
        payload,
        timestamp,
        latency_ms: w.latency_ms,
        attempts: w.attempts,
        retry_after_s: w.retry_after_s,
        signing_scheme: SIGNING_SCHEME,
      };
    }),
  );
  return {
    id: p.id,
    label: p.label,
    short_label: p.short_label,
    archetype: p.archetype,
    primary_workflow: p.primary_workflow,
    tenant: { ...p.tenant, open_blockers: 0, avg_triage_latency_s: seededTriageLatencyS(p.id), receipt_count: 0 },
    roi: roiCards(PRESET_KPIS[p.id]),
    samples: {
      saml: p.saml.map((s, i) => ({
        id: s.id,
        label: s.label,
        expected_fault: s.fault,
        xml: buildSamlXml({ ...samlBaseSpec(p, i), ...s.mutate }),
        expected_entity_id: p.idp_entity,
        expected_acs_url: acs,
        received_at: DEMO_NOW,
      })),
      scim: p.scim.map((s) => ({ id: s.id, label: s.label, expected_fault: s.fault, ...scimWithFault(p, s.fault) })),
      webhook,
    },
    default_evidence: p.default_evidence,
  };
}

export class MockEngine {
  private ledger = new ReceiptLedger();
  private seeded: Promise<void> | null = null;
  private profileCache: Promise<Profile[]> | null = null;
  private evalCache: Promise<EvalScorecard> | null = null;
  private drafts = new Map<string, StoredDraft>();

  private ensureSeeded(): Promise<void> {
    if (!this.seeded) this.seeded = this.seedLedger(true);
    return this.seeded;
  }

  /** Restore the chain and drafts from the IndexedDB vault, or write the deterministic genesis seed. */
  private async seedLedger(fromVault: boolean): Promise<void> {
    this.ledger.clear();
    this.drafts.clear();
    if (fromVault) {
      const stored = await vaultReceipts();
      if (stored.length > 0) {
        this.ledger.load(stored);
        for (const d of await vaultDrafts()) this.drafts.set(d.draft_id, d);
        trace("store", `idb vault restored receipts=${stored.length} drafts=${this.drafts.size}`);
        return;
      }
    }
    await this.ledger.append({
      profile: "system",
      action_type: "LEDGER_GENESIS",
      actor: "system",
      subject_ref: `seed-${SEED}`,
      payload: { seed: SEED, note: "Synthetic demo ledger genesis" },
    });
    for (const p of PROFILE_SEEDS) {
      for (let i = 1; i <= SEEDED_APPROVALS[p.id]; i++) {
        await this.ledger.append({
          profile: p.id,
          action_type: "DRAFT_APPROVED",
          actor: "Onboarding Lead (synthetic)",
          subject_ref: `DR-${TAGS[p.id]}-SEED0${i}`,
          payload: { profile: p.id, seeded: i },
        });
      }
    }
    await vaultPutReceipts(this.ledger.list());
    trace("receipt", `ledger seeded genesis + ${this.ledger.list().length - 1} receipts seed=${SEED}`, String(SEED));
  }

  /** Issued drafts (pending and decided), restored across reloads from the vault. */
  async listDrafts(): Promise<StoredDraft[]> {
    await this.ensureSeeded();
    return [...this.drafts.values()];
  }

  /** Re-read the vault after an Import State roundtrip. */
  async rehydrate(): Promise<void> {
    this.seeded = this.seedLedger(true);
    await this.seeded;
  }

  async importVault(receipts: Receipt[], drafts: StoredDraft[]): Promise<void> {
    await vaultReplace(receipts, drafts);
    await this.rehydrate();
  }

  async health(): Promise<HealthResponse> {
    return { status: "ok", mode: "standalone-mock", version: "1.0.0", seed: SEED };
  }

  profiles(): Promise<Profile[]> {
    if (!this.profileCache) this.profileCache = Promise.all(PROFILE_SEEDS.map(materializeProfile));
    return this.profileCache;
  }

  async reset(profile: ProfileId): Promise<ResetResult> {
    await this.seeded?.catch(() => undefined);
    await wipeVault();
    this.seeded = this.seedLedger(false);
    await this.seeded;
    return { status: "reset", profile, receipts: this.ledger.list().length };
  }

  private tenantFor(seed: ProfileSeed, alerts: AlertEvent[]): TenantSummary {
    return {
      ...seed.tenant,
      open_blockers: alerts.filter((a) => a.severity === "block").length,
      avg_triage_latency_s: seededTriageLatencyS(seed.id),
      receipt_count: this.ledger.list().filter((r) => r.profile === seed.id).length,
    };
  }

  async events(profile: ProfileId): Promise<EventsResponse> {
    await this.ensureSeeded();
    const seed = getSeed(profile);
    const tag = TAGS[seed.id];
    const alerts: AlertEvent[] = [
      ...seed.saml.map((s, i) => ({ s, kind: "saml" as const, fault: s.fault as string, n: i })),
      ...seed.scim.map((s, i) => ({ s, kind: "scim" as const, fault: s.fault as string, n: i })),
      ...seed.webhooks.map((s, i) => ({ s, kind: "webhook" as const, fault: s.fault as string, n: i })),
    ].map(({ s, kind, fault, n }) => ({
      id: `AL-${tag}-${kind.toUpperCase()}-${String(n + 1).padStart(2, "0")}`,
      kind,
      severity: s.alert.severity,
      title: s.alert.title,
      detail: s.alert.detail,
      fault_code: fault,
      sample_id: s.id,
      detected_at: s.alert.detected_at,
      triage_latency_s: s.alert.triage_latency_s,
    }));
    const rank = { block: 0, warn: 1, pass: 2 } as const;
    alerts.sort((a, b) => rank[a.severity] - rank[b.severity] || b.detected_at.localeCompare(a.detected_at));
    return { profile: seed.id, tenant: this.tenantFor(seed, alerts), events: alerts };
  }

  async samlInspect(req: SamlInspectRequest): Promise<SamlInspectResult> {
    const id = `EV-SAML-${tagOf(req.profile)}-${await shortHash(req.xml + req.expected_entity_id + req.expected_acs_url)}`;
    try {
      return inspectSaml(req, id);
    } catch (e) {
      if (e instanceof SamlParseError) throw new ApiPolicyError(400, "MALFORMED_XML", e.message);
      throw e;
    }
  }

  async scimReconcile(req: ScimReconcileRequest): Promise<ScimReconcileResult> {
    const id = `EV-SCIM-${tagOf(req.profile)}-${await shortHash(JSON.stringify([req.hris_roster, req.scim_users, req.scim_groups]))}`;
    return reconcileScim(req, id);
  }

  async webhookReplay(req: WebhookReplayRequest): Promise<WebhookReplayResult> {
    const seed = getSeed(req.profile);
    const id = `EV-WH-${tagOf(req.profile)}-${await shortHash(
      [req.payload, req.http_status, req.received_signature, req.oauth_scopes.join(" ")].join("|"),
    )}`;
    return replayWebhook(req, signingSecretFor(seed), id);
  }

  async commsDraft(req: CommsDraftRequest): Promise<CommsDraftResult> {
    if (!req.root_cause_verified) {
      throw new ApiPolicyError(
        422,
        "UNVERIFIED_ROOT_CAUSE",
        `Guardrail blocked the draft: root cause ${req.fault_code} is not backed by verified evidence. Re-run the inspector or replay, then attach its evidence ID.`,
      );
    }
    if (req.evidence_ids.length === 0) {
      throw new ApiPolicyError(422, "MISSING_EVIDENCE", "Guardrail blocked the draft: attach at least one verified evidence ID.");
    }
    if (!KNOWN_FAULTS.includes(req.fault_code)) {
      throw new ApiPolicyError(422, "UNKNOWN_FAULT_CODE", `No approved plain-English template exists for ${req.fault_code}.`);
    }
    const seed = getSeed(req.profile);
    const suffix = await shortHash(`${req.profile}|${req.fault_code}|${req.evidence_ids.join(",")}`);
    const built = buildDraft(
      req.fault_code,
      { tenant: seed.tenant.name, idp: seed.tenant.idp, hris: seed.tenant.hris },
      req.evidence_ids,
      `${TAGS[seed.id]}-${suffix.slice(0, 6)}`,
    );
    if (!built) throw new ApiPolicyError(422, "UNKNOWN_FAULT_CODE", `No template for ${req.fault_code}.`);
    const result: CommsDraftResult = { draft_id: `DR-${TAGS[seed.id]}-${suffix}`, ...built };
    await this.ensureSeeded();
    const prior = this.drafts.get(result.draft_id);
    const stored: StoredDraft = prior ?? { draft_id: result.draft_id, profile: seed.id, result, decision: null, receipt_hash: null };
    this.drafts.set(result.draft_id, stored);
    if (!prior) await vaultPutDraft(stored);
    return result;
  }

  async commsApprove(req: CommsApproveRequest): Promise<CommsApproveResult> {
    await this.ensureSeeded();
    const stored = this.drafts.get(req.draft_id);
    if (!stored) throw new ApiPolicyError(404, "DRAFT_NOT_FOUND", "Draft not found. Generate a fresh draft (demo data may have been reset).");
    const approver = req.approver.trim();
    if (!approver) throw new ApiPolicyError(422, "APPROVER_REQUIRED", "A named human approver is required before any decision is recorded.");
    const words = countWords(req.body);
    if (req.decision === "approve") {
      if (words > WORD_LIMIT) {
        throw new ApiPolicyError(422, "WORD_LIMIT_EXCEEDED", `Guardrail blocked approval: email is ${words} words; the limit is ${WORD_LIMIT}.`);
      }
      const leaks = countPiiLeaks(`${req.subject}\n${req.body}`);
      if (leaks > 0) {
        throw new ApiPolicyError(422, "PII_LEAK_BLOCKED", `Guardrail blocked approval: ${leaks} unredacted personal identifier(s) detected.`);
      }
    }
    const receipt = await this.ledger.append({
      profile: stored.profile,
      action_type: req.decision === "approve" ? "DRAFT_APPROVED" : "DRAFT_REJECTED",
      actor: approver,
      subject_ref: req.draft_id,
      payload: {
        decision: req.decision,
        subject: req.subject,
        body: req.body,
        word_count: words,
        note: req.note,
        evidence_ids: stored.result.escalation.evidence_ids,
        ticket_id: stored.result.escalation.ticket_id,
      },
    });
    trace("receipt", `receipt #${receipt.sequence} ${receipt.action_type} prev=${receipt.prev_hash.slice(0, 12)} hash=${receipt.receipt_hash.slice(0, 12)}`, receipt.payload_sha256);
    await vaultPutReceipts([receipt]);
    const decided: StoredDraft = { ...stored, decision: req.decision === "approve" ? "approved" : "rejected", receipt_hash: receipt.receipt_hash };
    this.drafts.set(req.draft_id, decided);
    await vaultPutDraft(decided);
    return { status: req.decision === "approve" ? "approved" : "rejected", receipt };
  }

  evalsLatest(): Promise<EvalScorecard> {
    if (!this.evalCache) this.evalCache = runGoldenSuite();
    return this.evalCache;
  }

  async receiptsVerify(): Promise<ReceiptVerifyResult> {
    await this.ensureSeeded();
    return this.ledger.verify();
  }
}

export const mockEngine = new MockEngine();
