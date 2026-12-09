import { Dialog } from "@base-ui/react/dialog";
import { X } from "lucide-react";
import type { EvalMetric, EvalScorecard } from "../lib/types";
import { StatusBadge } from "./ui";

function fmt(m: EvalMetric): string {
  return m.key === "pii_leak_rate" ? `${(m.value * 100).toFixed(2)}%` : m.key === "jargon_free_score" ? m.value.toFixed(2) : `${(m.value * 100).toFixed(0)}%`;
}

/** Interval mark: a thin track with the Wilson 95% CI as a rounded band and the point estimate as a tick. */
function CiBar({ m }: { m: EvalMetric }) {
  const point = m.key === "jargon_free_score" ? m.value : m.successes / m.trials;
  return (
    <div className="relative h-3 min-w-[6rem] rounded-full border border-line bg-inset" aria-hidden>
      <span
        className="absolute top-0.5 bottom-0.5 rounded-full"
        style={{
          left: `${m.ci_low * 100}%`,
          width: `${Math.max((m.ci_high - m.ci_low) * 100, 1.5)}%`,
          backgroundColor: "var(--accent-primary-soft)",
          boxShadow: "inset 0 0 0 1px var(--accent-text)",
        }}
      />
      <span
        className="absolute -top-0.5 -bottom-0.5 w-0.5 rounded-full"
        style={{ left: `calc(${point * 100}% - 1px)`, backgroundColor: "var(--ink-primary)" }}
      />
    </div>
  );
}

export function EvalScoreBody({ evals }: { evals: EvalScorecard }) {
  return (
    <>
      <div className="mt-4 grid grid-cols-2 gap-3 sm:grid-cols-4">
        <div className="inset p-3">
          <p className="text-xs text-muted">Golden cases</p>
          <p className="kpi mt-0.5 text-xl font-semibold text-ink">
            {evals.passed}/{evals.total}
          </p>
        </div>
        <div className="inset p-3">
          <p className="text-xs text-muted">Fault accuracy</p>
          <p className="kpi mt-0.5 text-xl font-semibold text-ink">{(evals.fault_accuracy * 100).toFixed(0)}%</p>
        </div>
        <div className="inset p-3">
          <p className="text-xs text-muted">PII leak rate</p>
          <p className="kpi mt-0.5 text-xl font-semibold text-ink">{(evals.pii_leak_rate * 100).toFixed(2)}%</p>
        </div>
        <div className="inset p-3">
          <p className="text-xs text-muted">Brier skill score</p>
          <p className="kpi mt-0.5 text-xl font-semibold text-ink">{evals.brier_skill_score.toFixed(3)}</p>
        </div>
      </div>

      <h3 className="mt-5 text-sm font-semibold text-ink">Gate metrics · Wilson 95% confidence intervals</h3>
      <div className="matte-well mt-2 min-w-0 overflow-x-auto px-3">
        <table className="w-full min-w-[34rem] text-left text-sm">
          <thead>
            <tr className="border-b border-line text-xs text-muted">
              <th scope="col" className="py-2 pr-3 font-semibold">Metric</th>
              <th scope="col" className="py-2 pr-3 font-semibold">Value</th>
              <th scope="col" className="py-2 pr-3 font-semibold">Gate</th>
              <th scope="col" className="py-2 pr-3 font-semibold">95% CI</th>
              <th scope="col" className="w-36 py-2 pr-3 font-semibold">
                <span className="sr-only">Interval chart</span>
              </th>
              <th scope="col" className="py-2 font-semibold">Status</th>
            </tr>
          </thead>
          <tbody>
            {evals.metrics.map((m) => (
              <tr key={m.key} className="border-b border-line" data-testid={`metric-${m.key}`}>
                <th scope="row" className="py-2.5 pr-3 font-medium text-ink">
                  {m.label}
                  <span className="mono block text-xs font-normal text-muted">{m.key}</span>
                </th>
                <td className="kpi py-2.5 pr-3 font-semibold text-ink">{fmt(m)}</td>
                <td className="py-2.5 pr-3 text-ink-2 tabular-nums">{m.threshold}</td>
                <td className="mono py-2.5 pr-3 text-xs text-ink-2">
                  [{m.ci_low.toFixed(3)}, {m.ci_high.toFixed(3)}]
                  <span className="block text-muted">
                    {m.successes}/{m.trials}
                  </span>
                </td>
                <td className="py-2.5 pr-3">
                  <CiBar m={m} />
                </td>
                <td className="py-2.5">
                  <StatusBadge status={m.passed ? "pass" : "block"} label={m.passed ? "Pass" : "Fail"} />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <h3 className="mt-5 text-sm font-semibold text-ink">Per-slice pass rate</h3>
      <ul className="mt-2 grid gap-2.5">
        {evals.slices.map((s) => {
          const ok = s.passed === s.total;
          return (
            <li key={s.key} className="grid grid-cols-[minmax(0,1fr)_auto] items-center gap-x-3 gap-y-1">
              <span className="truncate text-sm text-ink">{s.label}</span>
              <span className="kpi text-sm font-semibold text-ink">
                {s.passed}/{s.total}
              </span>
              <div
                className="bar-track col-span-2"
                role="meter"
                aria-label={`${s.label} pass rate`}
                aria-valuemin={0}
                aria-valuemax={s.total}
                aria-valuenow={s.passed}
              >
                <div
                  className="bar-fill"
                  style={{ width: `${(s.passed / s.total) * 100}%`, backgroundColor: ok ? "var(--status-pass-fg)" : "var(--status-block-fg)" }}
                />
              </div>
            </li>
          );
        })}
      </ul>
    </>
  );
}

export function EvalDialog({
  open,
  onOpenChange,
  evals,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  evals: EvalScorecard | null;
}) {
  return (
    <Dialog.Root open={open} onOpenChange={(o) => onOpenChange(o)}>
      <Dialog.Portal>
        <Dialog.Backdrop className="dialog-backdrop" />
        <Dialog.Viewport className="dialog-viewport">
          <Dialog.Popup className="dialog-popup glass glass-float p-4 sm:p-6" data-testid="eval-dialog">
            <div className="flex items-start justify-between gap-3">
              <div className="min-w-0">
                <p className="eyebrow">Statistical eval gate</p>
                <Dialog.Title className="mt-1 text-lg font-semibold tracking-tight text-ink">
                  Eval Scorecard · 50-Case Golden Suite
                </Dialog.Title>
                <Dialog.Description className="mt-1 text-sm text-ink-2">
                  15 SAML, 15 SCIM, 10 webhook, and 10 email cases, run through the same deterministic engines as the workbench.
                </Dialog.Description>
              </div>
              <Dialog.Close className="btn btn-ghost shrink-0 px-2">
                <X aria-hidden className="size-4" />
                <span className="sr-only">Close scorecard</span>
              </Dialog.Close>
            </div>
            {evals ? (
              <>
                <div className="mt-3 flex flex-wrap items-center gap-2 text-xs text-muted">
                  <StatusBadge status={evals.gate_passed ? "pass" : "block"} label={evals.gate_passed ? "Gate passed" : "Gate failed"} />
                  <span className="mono">{evals.run_id}</span>
                  <span className="mono">seed={evals.seed}</span>
                </div>
                <EvalScoreBody evals={evals} />
              </>
            ) : (
              <p className="mt-4 text-sm text-ink-2" role="status">
                Running the 50-case golden suite…
              </p>
            )}
          </Dialog.Popup>
        </Dialog.Viewport>
      </Dialog.Portal>
    </Dialog.Root>
  );
}
