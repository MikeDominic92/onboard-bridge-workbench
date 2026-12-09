// Two-tier versioned persistence.
//   Layer 1 · localStorage key `onboardbridge:v1:state`: small preferences and editable inputs,
//            validated on load; any schema drift or parse error falls back to the seeded default.
//   Layer 2 · IndexedDB `onboardbridge-vault` via idb: the SHA-256 receipt chain (strict durability),
//            issued comms drafts, and non-extractable HMAC CryptoKey objects.
// A BroadcastChannel keeps resets in sync across tabs; the DB handle is closed before
// deleteDatabase() so Reset Demo never stalls on a blocked upgrade.

import { deleteDB, openDB, type DBSchema, type IDBPDatabase } from "idb";
import { PROFILE_IDS, type CommsDraftResult, type ProfileId, type Receipt, type Theme } from "./types";
import { trace } from "./trace";

export const STATE_KEY = "onboardbridge:v1:state";
export const SEED = 20261207;
export const VAULT_DB = "onboardbridge-vault";
export const SYNC_CHANNEL = "onboardbridge-sync";

export const BENCH_MODES = ["saml", "scim", "webhook", "hris", "comms", "arch"] as const;
export type BenchMode = (typeof BENCH_MODES)[number];

export type WebhookProvider = "canonical" | "stripe" | "github" | "helpscout";

export interface WebhookInputs {
  provider: WebhookProvider;
  secret: string;
  body: string;
  header: string;
  timestamp: string;
}

export interface RoiInputs {
  tickets: number;
  deflection: number;
  costPerTicket: number;
  seHoursSaved: number;
  rollouts: number;
}

export interface SamlExpect {
  entity: string;
  acs: string;
  audience: string;
}

export interface CommsInputs {
  draft_id: string;
  subject: string;
  body: string;
  approver: string;
}

export interface ProfileInputs {
  comms?: CommsInputs;
  saml?: string;
  samlExpect?: SamlExpect;
  cert?: string;
  scim?: string;
  csv?: string;
  webhook?: WebhookInputs;
  roi?: RoiInputs;
}

export interface PersistedState {
  v: 1;
  seed: number;
  profile: ProfileId;
  mode: BenchMode;
  theme: Theme | null;
  split: number;
  traceOpen: boolean;
  resolved: string[];
  inputs: Partial<Record<ProfileId, ProfileInputs>>;
  notes: string;
}

export const DEFAULT_SPLIT = 34;
export const SPLIT_MIN = 25;
export const SPLIT_MAX = 55;

export function defaultState(profile: ProfileId = "ethena-compliance-saas"): PersistedState {
  return structuredClone({
    v: 1 as const,
    seed: SEED,
    profile,
    mode: "saml" as BenchMode,
    theme: null,
    split: DEFAULT_SPLIT,
    traceOpen: false,
    resolved: [],
    inputs: {},
    notes: "",
  });
}

const isObj = (x: unknown): x is Record<string, unknown> => typeof x === "object" && x !== null && !Array.isArray(x);
const isStr = (x: unknown): x is string => typeof x === "string";
const isNum = (x: unknown): x is number => typeof x === "number" && Number.isFinite(x);

function validInputs(raw: unknown): Partial<Record<ProfileId, ProfileInputs>> {
  const out: Partial<Record<ProfileId, ProfileInputs>> = {};
  if (!isObj(raw)) return out;
  for (const id of PROFILE_IDS) {
    const p = raw[id];
    if (!isObj(p)) continue;
    const next: ProfileInputs = {};
    for (const k of ["saml", "cert", "scim", "csv"] as const) if (isStr(p[k])) next[k] = p[k] as string;
    const c = p["comms"];
    if (isObj(c) && isStr(c["draft_id"]) && isStr(c["subject"]) && isStr(c["body"]) && isStr(c["approver"])) {
      next.comms = { draft_id: c["draft_id"], subject: c["subject"], body: c["body"], approver: c["approver"] };
    }
    const e = p["samlExpect"];
    if (isObj(e) && isStr(e["entity"]) && isStr(e["acs"]) && isStr(e["audience"])) next.samlExpect = { entity: e["entity"], acs: e["acs"], audience: e["audience"] };
    const w = p["webhook"];
    if (isObj(w) && ["canonical", "stripe", "github", "helpscout"].includes(String(w["provider"])) && isStr(w["secret"]) && isStr(w["body"]) && isStr(w["header"]) && isStr(w["timestamp"])) {
      next.webhook = { provider: w["provider"] as WebhookProvider, secret: w["secret"], body: w["body"], header: w["header"], timestamp: w["timestamp"] };
    }
    const r = p["roi"];
    if (isObj(r) && isNum(r["tickets"]) && isNum(r["deflection"]) && isNum(r["costPerTicket"]) && isNum(r["seHoursSaved"]) && isNum(r["rollouts"])) {
      next.roi = { tickets: r["tickets"], deflection: r["deflection"], costPerTicket: r["costPerTicket"], seHoursSaved: r["seHoursSaved"], rollouts: r["rollouts"] };
    }
    out[id] = next;
  }
  return out;
}

/** Runtime validation: anything that is not exactly a v1 state for seed 20261207 is rejected. */
export function validateState(raw: unknown): PersistedState | null {
  if (!isObj(raw) || raw["v"] !== 1 || raw["seed"] !== SEED) return null;
  const profile = raw["profile"];
  const mode = raw["mode"];
  if (!isStr(profile) || !(PROFILE_IDS as readonly string[]).includes(profile)) return null;
  if (!isStr(mode) || !(BENCH_MODES as readonly string[]).includes(mode)) return null;
  const split = isNum(raw["split"]) ? Math.min(SPLIT_MAX, Math.max(SPLIT_MIN, raw["split"])) : DEFAULT_SPLIT;
  const theme = raw["theme"] === "light" || raw["theme"] === "dark" ? (raw["theme"] as Theme) : null;
  const resolved = Array.isArray(raw["resolved"]) ? (raw["resolved"] as unknown[]).filter(isStr).slice(0, 200) : [];
  return {
    v: 1,
    seed: SEED,
    profile: profile as ProfileId,
    mode: mode as BenchMode,
    theme,
    split,
    traceOpen: raw["traceOpen"] === true,
    resolved,
    inputs: validInputs(raw["inputs"]),
    notes: isStr(raw["notes"]) ? raw["notes"].slice(0, 4000) : "",
  };
}

export function loadState(): PersistedState | null {
  try {
    const raw = window.localStorage.getItem(STATE_KEY);
    if (!raw) return null;
    return validateState(JSON.parse(raw));
  } catch {
    return null;
  }
}

export type SaveOutcome = "ok" | "degraded";

/** Writes never throw: QuotaExceededError or SecurityError degrade to an in-memory session. */
export function saveState(state: PersistedState): SaveOutcome {
  try {
    window.localStorage.setItem(STATE_KEY, JSON.stringify(state));
    return "ok";
  } catch {
    return "degraded";
  }
}

export function clearState(): void {
  try {
    window.localStorage.removeItem(STATE_KEY);
  } catch {
    /* storage unavailable; nothing to clear */
  }
}

/* ------------------------------------------------------------------ IndexedDB vault */

export interface StoredDraft {
  draft_id: string;
  profile: ProfileId;
  result: CommsDraftResult;
  decision: "approved" | "rejected" | null;
  receipt_hash: string | null;
}

export interface StoredKey {
  name: string;
  key: CryptoKey;
  algorithm: string;
  saved_at: string;
}

interface VaultSchema extends DBSchema {
  receipts: { key: number; value: Receipt };
  drafts: { key: string; value: StoredDraft };
  keys: { key: string; value: StoredKey };
}

let dbPromise: Promise<IDBPDatabase<VaultSchema>> | null = null;
let vaultBroken = false;

function vault(): Promise<IDBPDatabase<VaultSchema>> | null {
  if (vaultBroken || typeof indexedDB === "undefined") return null;
  if (!dbPromise) {
    dbPromise = openDB<VaultSchema>(VAULT_DB, 1, {
      upgrade(db) {
        db.createObjectStore("receipts", { keyPath: "sequence" });
        db.createObjectStore("drafts", { keyPath: "draft_id" });
        db.createObjectStore("keys", { keyPath: "name" });
      },
      blocking() {
        // Another tab wants to delete or upgrade the vault: release our handle immediately.
        void closeVault();
      },
    }).catch((e: unknown) => {
      vaultBroken = true;
      dbPromise = null;
      throw e;
    });
  }
  return dbPromise;
}

export async function closeVault(): Promise<void> {
  const p = dbPromise;
  dbPromise = null;
  if (!p) return;
  try {
    (await p).close();
  } catch {
    /* already closed */
  }
}

export async function vaultReceipts(): Promise<Receipt[]> {
  const db = vault();
  if (!db) return [];
  try {
    return await (await db).getAll("receipts");
  } catch {
    return [];
  }
}

/** Strict durability: the transaction resolves only once the browser has flushed it to disk. */
export async function vaultPutReceipts(receipts: Receipt[]): Promise<void> {
  const db = vault();
  if (!db || receipts.length === 0) return;
  try {
    const tx = (await db).transaction("receipts", "readwrite", { durability: "strict" });
    await Promise.all([...receipts.map((r) => tx.store.put(r)), tx.done]);
    const last = receipts[receipts.length - 1] as Receipt;
    trace("store", `idb receipts.put x${receipts.length} durability=strict head=#${last.sequence}`, last.receipt_hash);
  } catch {
    /* vault unavailable: the chain stays valid in memory for this session */
  }
}

export async function vaultDrafts(): Promise<StoredDraft[]> {
  const db = vault();
  if (!db) return [];
  try {
    return await (await db).getAll("drafts");
  } catch {
    return [];
  }
}

export async function vaultPutDraft(d: StoredDraft): Promise<void> {
  const db = vault();
  if (!db) return;
  try {
    const tx = (await db).transaction("drafts", "readwrite", { durability: "strict" });
    await Promise.all([tx.store.put(d), tx.done]);
    trace("store", `idb drafts.put ${d.draft_id} decision=${d.decision ?? "pending"}`, d.draft_id);
  } catch {
    /* in-memory only */
  }
}

export async function vaultSaveKey(name: string, key: CryptoKey, algorithm: string): Promise<boolean> {
  const db = vault();
  if (!db) return false;
  try {
    await (await db).put("keys", { name, key, algorithm, saved_at: new Date().toISOString() });
    trace("store", `idb keys.put ${name} extractable=${String(key.extractable)} alg=${algorithm}`, name);
    return true;
  } catch {
    return false;
  }
}

export async function vaultKeys(): Promise<StoredKey[]> {
  const db = vault();
  if (!db) return [];
  try {
    return await (await db).getAll("keys");
  } catch {
    return [];
  }
}

export async function vaultReplace(receipts: Receipt[], drafts: StoredDraft[]): Promise<void> {
  const db = vault();
  if (!db) return;
  try {
    const tx = (await db).transaction(["receipts", "drafts"], "readwrite", { durability: "strict" });
    const r = tx.objectStore("receipts");
    const d = tx.objectStore("drafts");
    await Promise.all([r.clear(), d.clear()]);
    await Promise.all([...receipts.map((x) => r.put(x)), ...drafts.map((x) => d.put(x)), tx.done]);
    trace("store", `idb vault replaced receipts=${receipts.length} drafts=${drafts.length}`);
  } catch {
    /* in-memory only */
  }
}

/** Close our handle first, then delete; a blocked delete resolves once other tabs release theirs. */
export async function wipeVault(): Promise<void> {
  await closeVault();
  vaultBroken = false;
  try {
    await deleteDB(VAULT_DB, { blocked: () => trace("store", "deleteDatabase waiting on another tab") });
    trace("store", `idb deleteDatabase ${VAULT_DB}`);
  } catch {
    /* nothing to delete */
  }
}

/* ------------------------------------------------------------------ cross-tab sync */

type SyncMessage = { type: "reset" } | { type: "import" };

let channel: BroadcastChannel | null = null;

function syncChannel(): BroadcastChannel | null {
  if (typeof BroadcastChannel === "undefined") return null;
  if (!channel) channel = new BroadcastChannel(SYNC_CHANNEL);
  return channel;
}

export function broadcast(msg: SyncMessage): void {
  syncChannel()?.postMessage(msg);
}

export function onBroadcast(fn: (msg: SyncMessage) => void): () => void {
  const ch = syncChannel();
  if (!ch) return () => undefined;
  const handler = (e: MessageEvent) => {
    const d = e.data as unknown;
    if (isObj(d) && (d["type"] === "reset" || d["type"] === "import")) fn(d as SyncMessage);
  };
  ch.addEventListener("message", handler);
  return () => ch.removeEventListener("message", handler);
}

/* ------------------------------------------------------------------ export / import */

export const EXPORT_FORMAT = "onboardbridge.state.v1";

export interface ExportBundle {
  format: typeof EXPORT_FORMAT;
  v: 1;
  seed: number;
  exported_at: string;
  state: PersistedState;
  receipts: Receipt[];
  drafts: StoredDraft[];
  vault_keys: { count: number; note: string };
}

export async function buildExport(state: PersistedState, receipts: Receipt[]): Promise<ExportBundle> {
  const drafts = await vaultDrafts();
  const keys = await vaultKeys();
  return {
    format: EXPORT_FORMAT,
    v: 1,
    seed: SEED,
    exported_at: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
    state,
    receipts,
    drafts,
    vault_keys: { count: keys.length, note: "Saved HMAC keys are non-extractable CryptoKey objects and are never exported." },
  };
}

const isReceipt = (r: unknown): r is Receipt =>
  isObj(r) &&
  isNum(r["sequence"]) &&
  ["profile", "action_type", "actor", "subject_ref", "payload_sha256", "prev_hash", "receipt_hash", "created_at"].every((k) => isStr(r[k]));

export function parseImport(text: string): ExportBundle {
  let raw: unknown;
  try {
    raw = JSON.parse(text);
  } catch {
    throw new Error("Import file is not valid JSON.");
  }
  if (!isObj(raw) || raw["format"] !== EXPORT_FORMAT || raw["v"] !== 1 || raw["seed"] !== SEED) {
    throw new Error(`Import file is not an ${EXPORT_FORMAT} bundle for seed ${SEED}.`);
  }
  const state = validateState(raw["state"]);
  if (!state) throw new Error("Import state block failed schema validation.");
  const receipts = Array.isArray(raw["receipts"]) ? (raw["receipts"] as unknown[]) : [];
  if (!receipts.every(isReceipt)) throw new Error("Import receipts failed schema validation.");
  const drafts = (Array.isArray(raw["drafts"]) ? (raw["drafts"] as unknown[]) : []).filter(
    (d): d is StoredDraft => isObj(d) && isStr(d["draft_id"]) && isStr(d["profile"]) && isObj(d["result"]),
  );
  return {
    format: EXPORT_FORMAT,
    v: 1,
    seed: SEED,
    exported_at: isStr(raw["exported_at"]) ? raw["exported_at"] : "",
    state,
    receipts: receipts as Receipt[],
    drafts,
    vault_keys: { count: 0, note: "" },
  };
}
