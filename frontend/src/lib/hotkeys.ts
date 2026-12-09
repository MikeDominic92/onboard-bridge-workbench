// Cmd/Ctrl+Enter runs the active view's diagnostic. Each visible panel registers its runner; the
// App-level keydown handler calls the runner for the current view. The latest closure is read
// through a ref, so a panel never has to re-register when its inputs change.

import { useEffect, useRef } from "react";
import type { ViewId } from "./types";

const runners = new Map<ViewId, () => void>();

export function runActiveDiagnostic(view: ViewId): boolean {
  const run = runners.get(view);
  if (!run) return false;
  run();
  return true;
}

export function useRunShortcut(view: ViewId, enabled: boolean, run: () => void): void {
  const latest = useRef(run);
  latest.current = run;
  useEffect(() => {
    if (!enabled) return;
    const fn = () => latest.current();
    runners.set(view, fn);
    return () => {
      if (runners.get(view) === fn) runners.delete(view);
    };
  }, [view, enabled]);
}
