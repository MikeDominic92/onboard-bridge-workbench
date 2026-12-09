import { CloudOff, Radio } from "lucide-react";
import type { ApiMode } from "../lib/types";

export function ModeBadge({ mode }: { mode: ApiMode | null }) {
  const live = mode === "live";
  return (
    <p
      className="flex min-h-[44px] items-center gap-2 pb-1 text-xs text-muted"
      data-testid="api-mode"
      data-mode={mode ?? "detecting"}
    >
      <span className={live ? "badge badge-pass" : "badge badge-neutral"}>
        {live ? <Radio aria-hidden className="size-3.5" /> : <CloudOff aria-hidden className="size-3.5" />}
        {mode === null ? "Detecting API…" : live ? "Live API" : "Standalone Preview"}
      </span>
      <span className="mono hidden md:inline">seed=20261207</span>
    </p>
  );
}
