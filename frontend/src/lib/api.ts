// Frozen OnboardBridge API client.
// Live mode: talks to FastAPI (or Docker Nginx proxy) at /api/*; every request and response goes
// through ./liveAdapters so the workbench contract (./types) maps onto the FastAPI contract.
// Standalone mode: when /api/health is missing, returns HTML, or is unreachable (e.g. a static
// Netlify draft preview), every call is served by the deterministic in-browser mock engine.
// Once live mode is detected nothing falls back to the mock engine: policy rejections surface as
// ApiPolicyError, and transport errors or contract drift surface as ordinary errors.

import { mockEngine } from "./mockEngine";
import type { StoredDraft } from "./storage";
import {
  fromApprove,
  fromDraft,
  fromEvals,
  fromEvents,
  fromProfile,
  fromReset,
  fromSaml,
  fromScim,
  fromVerify,
  fromWebhook,
  toApproveRequest,
  toDraftRequest,
  toSamlRequest,
  toScimRequest,
  toWebhookRequest,
} from "./liveAdapters";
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
    if (!type.includes("application/json")) throw new Error(`Non-JSON response from ${path} (HTTP ${res.status})`);
    return { status: res.status, body: await res.json() };
  } finally {
    clearTimeout(timer);
  }
}

/** True for the static browser build (`VITE_APP_MODE=browser`): zero network egress by design. */
export const BROWSER_BUILD = import.meta.env.VITE_APP_MODE === "browser";

/**
 * Browser build: standalone immediately, without a single fetch, so a static host never logs a
 * 404/405 for /api/health. Otherwise probe /api/health once; any failure means standalone.
 */
export function detectMode(): Promise<ApiMode> {
  if (BROWSER_BUILD) return Promise.resolve("standalone");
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
  else if (Array.isArray(detail) && isObj(detail[0]) && typeof detail[0]["msg"] === "string") {
    code = "VALIDATION_ERROR";
    const loc = Array.isArray(detail[0]["loc"]) ? (detail[0]["loc"] as unknown[]).join(".") : "";
    message = loc ? `${loc}: ${detail[0]["msg"]}` : (detail[0]["msg"] as string);
  } else if (isObj(detail)) {
    if (typeof detail["code"] === "string") code = detail["code"];
    if (typeof detail["message"] === "string") message = detail["message"];
  }
  if (isObj(body) && typeof body["code"] === "string") code = body["code"];
  return new ApiPolicyError(status, code, message);
}

/** One live request: 2xx JSON is returned, any 4xx/5xx JSON becomes an ApiPolicyError. */
async function liveFetch(path: string, init?: RequestInit): Promise<unknown> {
  const res = await fetchJson(path, init);
  if (res.status < 200 || res.status >= 300) throw policyErrorFrom(res.status, res.body);
  return res.body;
}

/** Live mode → FastAPI through an adapter (no mock fallback); standalone → mock engine. */
async function call<T>(path: string, init: RequestInit | undefined, adapt: (body: unknown) => T, standalone: () => Promise<T>): Promise<T> {
  if ((await detectMode()) === "standalone") return standalone();
  return adapt(await liveFetch(path, init));
}

const post = (body: unknown): RequestInit => ({ method: "POST", body: JSON.stringify(body) });
const eventsPath = (profile: ProfileId) => `/api/events?profile=${encodeURIComponent(profile)}`;

export const api = {
  mode: detectMode,

  /**
   * Standalone: the deterministic sample library. Live: tenant, samples, and ROI come from
   * /api/profiles + /api/events so every inspector run replays server-side data; preset labels and
   * evidence context are kept from the workbench preset with the same ID.
   */
  async profiles(): Promise<Profile[]> {
    const base = await mockEngine.profiles();
    if ((await detectMode()) === "standalone") return base;
    const [list, events] = await Promise.all([
      liveFetch("/api/profiles"),
      Promise.all(base.map((p) => liveFetch(eventsPath(p.id)))),
    ]);
    const live = isObj(list) && Array.isArray(list["profiles"]) ? (list["profiles"] as unknown[]) : [];
    return base.map((p, i) => {
      const lp = live.find((l) => isObj(l) && l["id"] === p.id);
      if (!lp) throw new Error(`Live API /api/profiles does not list preset "${p.id}".`);
      return fromProfile(p, lp, events[i]);
    });
  },

  reset: (profile: ProfileId): Promise<ResetResult> =>
    call("/api/demo/reset", post({ profile_id: profile }), (b) => fromReset(profile, b), () => mockEngine.reset(profile)),

  events: (profile: ProfileId): Promise<EventsResponse> =>
    call(eventsPath(profile), undefined, (b) => fromEvents(profile, b), () => mockEngine.events(profile)),

  samlInspect: (req: SamlInspectRequest): Promise<SamlInspectResult> =>
    call("/api/saml/inspect", post(toSamlRequest(req)), (b) => fromSaml(req, b), () => mockEngine.samlInspect(req)),

  scimReconcile: (req: ScimReconcileRequest): Promise<ScimReconcileResult> =>
    call("/api/scim/reconcile", post(toScimRequest(req)), (b) => fromScim(req, b), () => mockEngine.scimReconcile(req)),

  webhookReplay: (req: WebhookReplayRequest): Promise<WebhookReplayResult> =>
    call("/api/webhooks/replay", post(toWebhookRequest(req)), fromWebhook, () => mockEngine.webhookReplay(req)),

  /** Live 422s (UNVERIFIED_ROOT_CAUSE, UNKNOWN_FAULT_CODE) surface as ApiPolicyError. */
  commsDraft: (req: CommsDraftRequest): Promise<CommsDraftResult> =>
    call("/api/comms/draft", post(toDraftRequest(req)), (b) => fromDraft(req, b), () => mockEngine.commsDraft(req)),

  /** Live 422s (POLICY_BLOCKED: word limit, PII, missing evidence) surface as ApiPolicyError. */
  commsApprove: (req: CommsApproveRequest): Promise<CommsApproveResult> =>
    call("/api/comms/approve", post(toApproveRequest(req)), fromApprove, () => mockEngine.commsApprove(req)),

  evalsLatest: (): Promise<EvalScorecard> => call("/api/evals/latest", undefined, fromEvals, () => mockEngine.evalsLatest()),

  /** Issued comms drafts with their decisions. Standalone: restored from the IndexedDB vault. */
  async drafts(): Promise<StoredDraft[]> {
    if ((await detectMode()) === "standalone") return mockEngine.listDrafts();
    return [];
  },

  receiptsVerify: (): Promise<ReceiptVerifyResult> =>
    call("/api/receipts/verify", undefined, fromVerify, () => mockEngine.receiptsVerify()),
};
