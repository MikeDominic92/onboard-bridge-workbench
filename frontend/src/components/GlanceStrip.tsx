import { useEffect, useState } from "react";
import { ChevronDown, ChevronUp, CircleCheck, Play } from "lucide-react";
import { useWorkbench } from "../state";
import { GLANCE } from "../lib/glance";

const STORAGE_KEY = "onboardbridge.glance.hidden";

function readHidden(): boolean {
  try {
    return window.localStorage.getItem(STORAGE_KEY) === "1";
  } catch {
    return false;
  }
}

/** Collapsible plain-English summary: what the app solves, role-fit proof, and one action. */
export function GlanceStrip() {
  const { profile, inspectTrace } = useWorkbench();
  const copy = GLANCE[profile.id];
  const [hidden, setHidden] = useState(readHidden);
  const [ran, setRan] = useState(false);

  // A new preset gets a fresh takeaway slot.
  useEffect(() => setRan(false), [profile.id]);

  const toggle = () => {
    setHidden((h) => {
      const next = !h;
      try {
        window.localStorage.setItem(STORAGE_KEY, next ? "1" : "0");
      } catch {
        /* storage unavailable: keep in-memory state only */
      }
      return next;
    });
  };

  const run = () => {
    const { kind, sampleId, fault } = copy.action;
    const pool: ReadonlyArray<{ id: string; expected_fault: string }> = profile.samples[kind];
    const target = pool.find((s) => s.id === sampleId) ?? pool.find((s) => s.expected_fault === fault);
    inspectTrace(kind, target?.id ?? sampleId);
    setRan(true);
  };

  return (
    <section className="glance" aria-labelledby="glance-heading" data-testid="glance-strip" data-hidden={hidden || undefined}>
      <div className="glance-head">
        <h2 id="glance-heading" className="min-w-0 text-[0.8125rem] font-semibold text-ink">
          At a glance
          <span className="font-normal text-muted max-sm:hidden"> · {copy.role}</span>
        </h2>
        <button
          type="button"
          className="btn btn-ghost btn-lead glance-toggle"
          onClick={toggle}
          aria-expanded={!hidden}
          aria-controls="glance-body"
          data-testid="glance-toggle"
        >
          {hidden ? <ChevronDown aria-hidden className="size-4" /> : <ChevronUp aria-hidden className="size-4" />}
          {hidden ? "Show summary" : "Hide summary"}
        </button>
      </div>
      <div id="glance-body" className="glance-body" hidden={hidden}>
        <div className="glance-cell">
          <h3 className="ledger-label">What this solves</h3>
          <p className="mt-1 text-[0.875rem] leading-snug text-ink" data-testid="glance-solves">
            {copy.solves}
          </p>
        </div>
        <div className="glance-cell">
          <h3 className="ledger-label">Why Michael Hoang fits this role</h3>
          <ul className="mt-1 grid gap-1 text-[0.8125rem] text-ink-2" data-testid="glance-proof">
            {copy.proof.map((p) => (
              <li key={p} className="flex gap-2">
                <CircleCheck aria-hidden className="mt-0.5 size-3.5 shrink-0 text-pass" strokeWidth={2.25} />
                <span className="min-w-0">{p}</span>
              </li>
            ))}
          </ul>
        </div>
        <div className="glance-cell grid content-start gap-2">
          <h3 className="ledger-label">Watch it work</h3>
          <button
            type="button"
            className="btn btn-primary btn-lead w-full whitespace-normal"
            onClick={run}
            data-testid="glance-action"
          >
            <Play aria-hidden className="size-4" />
            {copy.action.label}
          </button>
          <p className="text-xs leading-snug text-ink-2" aria-live="polite" data-testid="glance-takeaway">
            {ran ? (
              <>
                <strong className="font-semibold text-ink">Takeaway: </strong>
                {copy.takeaway}
              </>
            ) : (
              "One click opens the real check with sample data and runs it."
            )}
          </p>
        </div>
      </div>
    </section>
  );
}
