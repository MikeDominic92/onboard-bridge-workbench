import { useEffect, useRef } from "react";
import { useWorkbench } from "./state";
import { ApiPolicyError, type AlertKind } from "./lib/types";

export interface ErrorInfo {
  title: string;
  code?: string;
  message: string;
}

export function errorMessage(e: unknown): ErrorInfo {
  if (e instanceof ApiPolicyError) return { title: `HTTP ${e.status}`, code: e.code, message: e.message };
  return { title: "Request failed", message: e instanceof Error ? e.message : "Unknown error" };
}

/** Applies a cross-view "Inspect Trace" preload once per request nonce (including after remounts). */
export function usePreloadedSample<T extends { id: string }>(kind: AlertKind, samples: T[], apply: (s: T) => void): void {
  const { preload } = useWorkbench();
  const applied = useRef<number | null>(null);
  useEffect(() => {
    if (!preload || preload.kind !== kind || applied.current === preload.nonce) return;
    const sample = samples.find((s) => s.id === preload.sampleId);
    if (!sample) return;
    applied.current = preload.nonce;
    apply(sample);
  }, [preload, kind, samples, apply]);
}
