import type { ReactNode } from "react";
import type { LampState } from "../state";
import type { Status } from "../lib/types";

export const cx = (...parts: Array<string | false | null | undefined>): string => parts.filter(Boolean).join(" ");

export const MOD_KEY = typeof navigator !== "undefined" && /Mac|iPhone|iPad/.test(navigator.platform) ? "cmd" : "ctrl";

const CHIP_TEXT: Record<Status, string> = { pass: "pass", warn: "warn", block: "fault" };

export function Chip({ status, children, testId }: { status: Status | "off"; children?: ReactNode; testId?: string }) {
  const tone = status === "block" ? "fault" : status;
  return (
    <span className={`chip chip--${tone}`} data-testid={testId}>
      {children ?? (status === "off" ? "idle" : CHIP_TEXT[status])}
    </span>
  );
}

export function Lamp({ state, label }: { state: LampState; label?: string }) {
  return <span className="lamp" data-state={state} role={label ? "img" : undefined} aria-label={label} aria-hidden={label ? undefined : true} />;
}

export function Section({ label, aside, children, id }: { label: string; aside?: ReactNode; children: ReactNode; id?: string }) {
  return (
    <section className="section" aria-labelledby={id}>
      <div className="section__head">
        <h3 className="label" id={id}>
          {label}
        </h3>
        {aside}
      </div>
      {children}
    </section>
  );
}

export function Field({ label, children, htmlFor }: { label: string; htmlFor: string; children: ReactNode }) {
  return (
    <div className="fieldset">
      <label className="label" htmlFor={htmlFor}>
        {label}
      </label>
      {children}
    </div>
  );
}

export function KV({ rows, testId }: { rows: Array<[string, ReactNode]>; testId?: string }) {
  return (
    <dl className="kv mono" data-testid={testId}>
      {rows.map(([k, v]) => (
        <div key={k} style={{ display: "contents" }}>
          <dt>{k}</dt>
          <dd>{v}</dd>
        </div>
      ))}
    </dl>
  );
}

export const pct = (n: number, digits = 0) => `${(n * 100).toFixed(digits)}%`;
