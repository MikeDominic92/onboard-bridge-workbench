import { createContext, useContext } from "react";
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
  ViewId,
} from "./lib/types";

export interface Preload {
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
  evidence: EvidenceContext;
  receipts: ReceiptVerifyResult | null;
  preload: Preload | null;
  navigate: (view: ViewId) => void;
  inspectTrace: (kind: AlertKind, sampleId: string) => void;
  sendEvidence: (ctx: EvidenceContext) => void;
  notify: (message: string, tone?: ToastTone) => void;
  refreshLedger: () => Promise<ReceiptVerifyResult | null>;
  refreshEvents: () => Promise<void>;
  openEvals: () => void;
}

export const WorkbenchContext = createContext<Workbench | null>(null);

export function useWorkbench(): Workbench {
  const ctx = useContext(WorkbenchContext);
  if (!ctx) throw new Error("useWorkbench must be used inside WorkbenchContext");
  return ctx;
}
