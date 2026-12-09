// Frozen OnboardBridge API client.
// Live mode: talks to FastAPI (or Docker Nginx proxy) at /api/*.
// Standalone mode: when /api/health is missing, returns HTML, or is unreachable (e.g. a static
// Netlify draft preview), every call is served by the deterministic in-browser mock engine.

import { mockEngine } from "./mockEngine";
import {
  ApiPolicyError,
  type ApiMode,
  type CommsApproveRequest,
  type CommsApproveResult,
  type CommsDraftRequest,
  type CommsDraftResult,
  type EvalScorecard,
  type EventsResponse,
  type Profile,
  type ProfileId,
  type ReceiptVerifyResult,
  type ResetResult,
  type SamlInspectRequest,
  type SamlInspectResult,
  type ScimReconcileRequest,
  type ScimReconcileResult,
  type WebhookReplayRequest,
  type WebhookReplayResult,
} from "./types";

const HEALTH_TIMEOUT_MS = 2500;
const CALL_TIMEOUT_MS = 8000;

let modePromise: Promise<ApiMode> | null = null;

type Guard<T> = (x: unknown) => x is T;
const isObj = (x: unknown): x is Record<string, unknown> => typeof x === "object" && x !== null;

async function fetchJson(path: string, init: RequestInit = {}, timeoutMs = CALL_TIMEOUT_MS): Promise<{ status: number; body: unknown }> {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetch(path, {
      ...init,
      signal: ctrl.signal,
      headers: { Accept: "application/json", ...(init.body ? { "Content-Type": "application/json" } : {}), ...init.headers },
    });
    const type = res.headers.get("content-type") ?? "";
    if (!type.includes("application/json")) throw new Error(`Non-JSON response (${res.status})`);
    return { status: res.status, body: await res.json() };
  } finally {
    clearTimeout(timer);
  }
}

/** Probe /api/health once; any failure means we run as a standalone preview. */
export function detectMode(): Promise<ApiMode> {
  if (!modePromise) {
    modePromise = (async () => {
      try {
        const { status, body } = await fetchJson("/api/health", {}, HEALTH_TIMEOUT_MS);
        if (status === 200 && isObj(body) && (body["status"] === "ok" || body["ok"] === true)) return "live";
      } catch {
        /* fall through to standalone */
      }
      return "standalone";
    })();
  }
  return modePromise;
}

function policyErrorFrom(status: number, body: unknown): ApiPolicyError {
  let code = `HTTP_${status}`;
  let message = `Request rejected with HTTP ${status}.`;
  const detail = isObj(body) ? body["detail"] : undefined;
  if (typeof detail === "string") message = detail;
  else if (isObj(detail)) {
    if (typeof detail["code"] === "string") code = detail["code"];
    if (typeof detail["message"] === "string") message = detail["message"];
  } else if (Array.isArray(detail) && isObj(detail[0]) && typeof detail[0]["msg"] === "string") {
    message = detail[0]["msg"];
  }
  if (isObj(body) && typeof body["code"] === "string") code = body["code"];
  return new ApiPolicyError(status, code, message);
}

/**
 * Live-first call: on a well-formed live response we use it; policy rejections (4xx JSON)
 * surface as ApiPolicyError; transport errors, 5xx, HTML, or unexpected shapes fall back to the
 * mock engine so the workbench never dead-ends during a demo.
 */
async function call<T>(path: string, init: RequestInit | undefined, guard: Guard<T>, fallback: () => Promise<T>): Promise<T> {
  if ((await detectMode()) === "standalone") return fallback();
  let res: { status: number; body: unknown };
  try {
    res = await fetchJson(path, init);
  } catch {
    return fallback();
  }
  if (res.status >= 400 && res.status < 500 && res.status !== 404 && res.status !== 405) {
    throw policyErrorFrom(res.status, res.body);
  }
  if (res.status >= 200 && res.status < 300 && guard(res.body)) return res.body;
  return fallback();
}

const post = (body: unknown): RequestInit => ({ method: "POST", body: JSON.stringify(body) });

const isProfileList = (x: unknown): x is Profile[] =>
  Array.isArray(x) && x.every((p) => isObj(p) && typeof p["id"] === "string");
const isEvents: Guard<EventsResponse> = (x): x is EventsResponse =>
  isObj(x) && Array.isArray(x["events"]) && isObj(x["tenant"]) && typeof (x["tenant"] as Record<string, unknown>)["name"] === "string";
const isSaml: Guard<SamlInspectResult> = (x): x is SamlInspectResult =>
  isObj(x) && typeof x["fault_code"] === "string" && Array.isArray(x["checks"]) && isObj(x["metadata"]);
const isScim: Guard<ScimReconcileResult> = (x): x is ScimReconcileResult =>
  isObj(x) && typeof x["fault_code"] === "string" && Array.isArray(x["conflicts"]) && isObj(x["summary"]);
const isWebhook: Guard<WebhookReplayResult> = (x): x is WebhookReplayResult =>
  isObj(x) && typeof x["fault_code"] === "string" && typeof x["repro_script"] === "string" && typeof x["expected_signature"] === "string";
const isDraft: Guard<CommsDraftResult> = (x): x is CommsDraftResult =>
  isObj(x) && typeof x["draft_id"] === "string" && isObj(x["email"]) && isObj(x["escalation"]);
const isApprove: Guard<CommsApproveResult> = (x): x is CommsApproveResult =>
  isObj(x) && isObj(x["receipt"]) && typeof (x["receipt"] as Record<string, unknown>)["receipt_hash"] === "string";
const isEvals: Guard<EvalScorecard> = (x): x is EvalScorecard =>
  isObj(x) && Array.isArray(x["metrics"]) && Array.isArray(x["slices"]) && typeof x["fault_accuracy"] === "number";
const isVerify: Guard<ReceiptVerifyResult> = (x): x is ReceiptVerifyResult =>
  isObj(x) && typeof x["valid"] === "boolean" && Array.isArray(x["receipts"]);
const isReset: Guard<ResetResult> = (x): x is ResetResult => isObj(x) && typeof x["status"] === "string";

export const api = {
  mode: detectMode,

  /**
   * Profiles always carry the deterministic sample library; live tenant metadata (when the
   * backend returns a compatible shape) overlays the synthetic defaults.
   */
  async profiles(): Promise<Profile[]> {
    const base = await mockEngine.profiles();
    if ((await detectMode()) === "standalone") return base;
    try {
      const { status, body } = await fetchJson("/api/profiles");
      const list = isObj(body) && Array.isArray(body["profiles"]) ? body["profiles"] : body;
      if (status !== 200 || !isProfileList(list)) return base;
      return base.map((p) => {
        const live = list.find((l) => l.id === p.id);
        if (!live) return p;
        return {
          ...p,
          label: typeof live.label === "string" ? live.label : p.label,
          tenant: isObj(live.tenant) && typeof live.tenant.name === "string" ? { ...p.tenant, ...live.tenant } : p.tenant,
        };
      });
    } catch {
      return base;
    }
  },

  reset: (profile: ProfileId) =>
    call("/api/demo/reset", post({ profile }), isReset, () => mockEngine.reset(profile)),

  events: (profile: ProfileId) =>
    call(`/api/events?profile=${encodeURIComponent(profile)}`, undefined, isEvents, () => mockEngine.events(profile)),

  samlInspect: (req: SamlInspectRequest) => call("/api/saml/inspect", post(req), isSaml, () => mockEngine.samlInspect(req)),

  scimReconcile: (req: ScimReconcileRequest) =>
    call("/api/scim/reconcile", post(req), isScim, () => mockEngine.scimReconcile(req)),

  webhookReplay: (req: WebhookReplayRequest) =>
    call("/api/webhooks/replay", post(req), isWebhook, () => mockEngine.webhookReplay(req)),

  commsDraft: (req: CommsDraftRequest) => call("/api/comms/draft", post(req), isDraft, () => mockEngine.commsDraft(req)),

  commsApprove: (req: CommsApproveRequest) =>
    call("/api/comms/approve", post(req), isApprove, () => mockEngine.commsApprove(req)),

  evalsLatest: () => call("/api/evals/latest", undefined, isEvals, () => mockEngine.evalsLatest()),

  receiptsVerify: () => call("/api/receipts/verify", undefined, isVerify, () => mockEngine.receiptsVerify()),
};
