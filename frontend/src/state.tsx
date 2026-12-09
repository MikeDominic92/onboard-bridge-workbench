import { createContext, useContext } from "react";
import type { BenchMode, ProfileInputs } from "./lib/storage";
import type {
  AlertKind,
  ApiMode,
  EvalScorecard,
  EventsResponse,
  EvidenceContext,
  Profile,
  ReceiptVerifyResult,
  Status,
  TenantSummary,
} from "./lib/types";

export type LampId = "IDP" | "ACS" | "CLK" | "DIR" | "HOOK" | "TEST";
export type LampState = "live" | "fault" | "wait" | "sync" | "off";
export const LAMP_IDS: LampId[] = ["IDP", "ACS", "CLK", "DIR", "HOOK", "TEST"];

/** A queue row (or the commit key) asking a well to load one preset sample and run it. */
export interface LoadRequest {
  kind: AlertKind;
  sampleId: string;
  nonce: number;
}

export type ToastTone = Status | "info";

export interface Workbench {
  mode: ApiMode | null;
  profiles: Profile[];
  profile: Profile;
  tenant: TenantSummary;
  events: EventsResponse | null;
  evals: EvalScorecard | null;
  receipts: ReceiptVerifyResult | null;
  evidence: EvidenceContext;
  inputs: ProfileInputs;
  setInput: <K extends keyof ProfileInputs>(key: K, value: ProfileInputs[K]) => void;
  load: LoadRequest | null;
  benchMode: BenchMode;
  setBenchMode: (m: BenchMode) => void;
  report: (lamp: LampId, state: LampState, note: string, source?: string) => void;
  sendEvidence: (ctx: EvidenceContext) => void;
  notify: (message: string, tone?: ToastTone) => void;
  refreshLedger: () => Promise<ReceiptVerifyResult | null>;
  refreshEvents: () => Promise<void>;
  notes: string;
  setNotes: (n: string) => void;
}

export const WorkbenchContext = createContext<Workbench | null>(null);

export function useWorkbench(): Workbench {
  const ctx = useContext(WorkbenchContext);
  if (!ctx) throw new Error("useWorkbench must be used inside WorkbenchContext");
  return ctx;
}

export function statusToLamp(s: Status): LampState {
  return s === "pass" ? "live" : s === "warn" ? "wait" : "fault";
}
