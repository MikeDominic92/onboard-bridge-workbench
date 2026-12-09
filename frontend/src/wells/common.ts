import { useEffect, useRef } from "react";
import { useWorkbench } from "../state";
import type { AlertKind } from "../lib/types";

/** Apply each queue-row / commit-key load request exactly once per nonce. */
export function useLoadRequest(kind: AlertKind, apply: (sampleId: string) => void): void {
  const { load } = useWorkbench();
  const applied = useRef<number | null>(null);
  const latest = useRef(apply);
  latest.current = apply;
  useEffect(() => {
    if (!load || load.kind !== kind || applied.current === load.nonce) return;
    applied.current = load.nonce;
    latest.current(load.sampleId);
  }, [load, kind]);
}

/** Monotonic run counter: results from a superseded run are dropped. */
export function useRunGuard(): () => () => boolean {
  const counter = useRef(0);
  return () => {
    const mine = ++counter.current;
    return () => mine === counter.current;
  };
}

export const shortHash = (hex: string, n = 12) => (hex ? `${hex.slice(0, n)}…` : "");
