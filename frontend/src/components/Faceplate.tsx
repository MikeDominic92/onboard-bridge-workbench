import { useEffect, useRef, type ChangeEvent, type KeyboardEvent as ReactKeyboardEvent, type PointerEvent as ReactPointerEvent } from "react";
import { Dialog } from "@base-ui/react/dialog";
import { LAMP_IDS, type LampId, type LampState, type ToastTone } from "../state";
import { BENCH_MODES, SEED, SPLIT_MAX, SPLIT_MIN, type BenchMode } from "../lib/storage";
import type { AlertEvent, AlertKind, EvalScorecard, TenantSummary } from "../lib/types";
import { CLAIMS } from "../lib/claims";
import { clearTrace, useTrace } from "../lib/trace";
import { Chip, Lamp, cx, pct } from "./bits";

/* ------------------------------------------------------------ lamp row */

const LAMP_TITLES: Record<LampId, string> = {
  IDP: "Identity provider assertion",
  ACS: "Assertion consumer service and audience",
  CLK: "Clock skew and conditions window",
  DIR: "Directory sync: SCIM and HRIS",
  HOOK: "Webhook signature and delivery",
  TEST: "Golden eval suite and receipt chain",
};

export function LampRow({ lamps }: { lamps: Record<LampId, { state: LampState; note: string }> }) {
  return (
    <div className="lamps" data-testid="led-row" role="list" aria-label="Instrument lamps">
      {LAMP_IDS.map((id) => {
        const l = lamps[id];
        return (
          <div key={id} className="lamp-cell" role="listitem" title={LAMP_TITLES[id]} data-testid={`led-${id}`} data-state={l.state}>
            <Lamp state={l.state} />
            <span className="lamp-cell__id">{id}</span>
            <span className="lamp-cell__state">
              {l.state} · {l.note}
            </span>
          </div>
        );
      })}
    </div>
  );
}

/* ------------------------------------------------------------ left bench */

export type ChannelFilter = "all" | AlertKind;
const FILTERS: Array<{ id: ChannelFilter; label: string }> = [
  { id: "all", label: "all" },
  { id: "saml", label: "saml" },
  { id: "scim", label: "scim" },
  { id: "webhook", label: "hook" },
];

const fmtTriage = (s: number | null) => (s === null ? "n/a" : `${Math.floor(s / 60)}m ${String(s % 60).padStart(2, "0")}s`);

export function LeftBench(p: {
  tenant: TenantSummary;
  events: AlertEvent[];
  receiptCount: number;
  resolved: string[];
  selectedId: string | null;
  filter: ChannelFilter;
  onFilter: (f: ChannelFilter) => void;
  onSelect: (e: AlertEvent) => void;
  onToggleResolved: (id: string) => void;
  vault: VaultStripProps;
}) {
  const open = p.events.filter((e) => e.severity === "block" && !p.resolved.includes(e.id)).length;
  const rows = p.events.filter((e) => p.filter === "all" || e.kind === p.filter);
  return (
    <aside className="panel panel--rack" aria-label="Event queue" data-testid="left-bench">
      <dl className="telemetry" data-testid="telemetry">
        <div>
          <dt className="label">health score</dt>
          <dd data-testid="kpi-health">{p.tenant.health_score}</dd>
        </div>
        <div>
          <dt className="label">open blockers</dt>
          <dd data-testid="kpi-blockers">{open}</dd>
        </div>
        <div>
          <dt className="label">avg triage</dt>
          <dd>{fmtTriage(p.tenant.avg_triage_latency_s)}</dd>
        </div>
        <div>
          <dt className="label">audit receipts</dt>
          <dd data-testid="kpi-receipts">{p.receiptCount}</dd>
        </div>
        <div>
          <dt className="label">golden evals</dt>
          <dd data-claim="eval_pass">{CLAIMS.display.eval_pass}</dd>
        </div>
      </dl>
      <div className="filters">
        <div className="detents" role="radiogroup" aria-label="Channel filter" data-testid="channel-filter">
          {FILTERS.map((f) => (
            <button
              key={f.id}
              type="button"
              role="radio"
              className="detent"
              aria-checked={p.filter === f.id}
              data-testid={`filter-${f.id}`}
              onClick={() => p.onFilter(f.id)}
            >
              {f.label}
            </button>
          ))}
        </div>
      </div>
      <div className="queue-well">
        <table className="queue" data-testid="event-queue">
          <caption className="sr-only">Events for {p.tenant.name}; select a row to load and diagnose its payload</caption>
          <colgroup>
            <col style={{ width: 26 }} />
            <col style={{ width: 58 }} />
            <col />
            <col style={{ width: 70 }} />
          </colgroup>
          <thead>
            <tr>
              <th scope="col">
                <span className="sr-only">State</span>
              </th>
              <th scope="col" className="label">
                time
              </th>
              <th scope="col" className="label">
                event
              </th>
              <th scope="col">
                <span className="sr-only">Resolution</span>
              </th>
            </tr>
          </thead>
          <tbody>
            {rows.map((e) => {
              const resolved = p.resolved.includes(e.id);
              const lamp: LampState = resolved ? "off" : e.severity === "block" ? "fault" : e.severity === "warn" ? "wait" : "live";
              return (
                <tr key={e.id} className="qrow" data-selected={p.selectedId === e.id} data-resolved={resolved} data-testid={`queue-row-${e.id}`}>
                  <td>
                    <Lamp state={lamp} label={resolved ? "resolved" : e.severity === "block" ? "blocking" : e.severity === "warn" ? "warning" : "healthy"} />
                  </td>
                  <td className="mono muted">{e.detected_at.slice(11, 16)}</td>
                  <td>
                    <button
                      type="button"
                      className="qbtn qtitle"
                      aria-current={p.selectedId === e.id ? "true" : undefined}
                      onClick={() => p.onSelect(e)}
                      title={`${e.kind.toUpperCase()} · ${e.fault_code} · ${e.detail}`}
                      data-testid={`queue-select-${e.id}`}
                    >
                      <span className="mono muted">{e.kind === "webhook" ? "hook" : e.kind} </span>
                      {e.title}
                    </button>
                  </td>
                  <td>
                    <button
                      type="button"
                      className="key key--quiet resolve"
                      aria-pressed={resolved}
                      aria-label={`${resolved ? "Reopen" : "Resolve"} ${e.title}`}
                      data-testid={`resolve-${e.id}`}
                      onClick={() => p.onToggleResolved(e.id)}
                    >
                      {resolved ? "reopen" : "resolve"}
                    </button>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
        {rows.length === 0 ? <p className="body muted" style={{ padding: 8 }}>No events on this channel.</p> : null}
      </div>
      <VaultStrip {...p.vault} />
    </aside>
  );
}

/* ------------------------------------------------------------ vault strip */

export interface VaultStripProps {
  verified: number | null;
  total: number | null;
  degraded: boolean;
  resetting: boolean;
  onExport: () => void;
  onImport: (file: File) => void;
  onReset: () => void;
}

/** Machined floor of the left rack: local persistence readout plus three square utility keys. */
function VaultStrip(v: VaultStripProps) {
  const fileRef = useRef<HTMLInputElement>(null);
  const onFile = (e: ChangeEvent<HTMLInputElement>) => {
    const f = e.currentTarget.files?.[0];
    e.currentTarget.value = "";
    if (f) v.onImport(f);
  };
  const chain = v.verified === null || v.total === null ? "checking" : `${v.verified}/${v.total}`;
  return (
    <section className="vault" aria-label="Local vault and persistence" data-testid="vault-strip">
      <dl className="vault__readout mono">
        <div>
          <dt className="label">state</dt>
          <dd data-testid="vault-storage">{v.degraded ? "in-memory only" : "localStorage + IndexedDB"}</dd>
        </div>
        <div>
          <dt className="label">receipts verified</dt>
          <dd data-testid="vault-receipts">{chain}</dd>
        </div>
        <div>
          <dt className="label">seed</dt>
          <dd>{SEED}</dd>
        </div>
      </dl>
      <div className="vault__keys">
        <button type="button" className="key key--quiet" onClick={v.onExport} data-testid="vault-export">
          export json
        </button>
        <button type="button" className="key key--quiet" onClick={() => fileRef.current?.click()} data-testid="vault-import">
          import json
        </button>
        <input ref={fileRef} type="file" accept="application/json,.json" hidden data-testid="vault-import-file" onChange={onFile} />
        <button type="button" className="key key--quiet" onClick={v.onReset} disabled={v.resetting} data-testid="vault-reset">
          reset seed
        </button>
      </div>
      <p className="vault__legend mono muted">
        <kbd>ctrl+enter</kbd> inspect · <kbd>~</kbd> trace
      </p>
    </section>
  );
}

/* ------------------------------------------------------------ divider */

export function Divider({ split, onSplit }: { split: number; onSplit: (n: number) => void }) {
  const dragging = useRef(false);
  const ref = useRef<HTMLDivElement>(null);
  const clamp = (n: number) => Math.round(Math.min(SPLIT_MAX, Math.max(SPLIT_MIN, n)));
  const onPointerDown = (e: ReactPointerEvent<HTMLDivElement>) => {
    dragging.current = true;
    e.currentTarget.setPointerCapture(e.pointerId);
    e.currentTarget.dataset["dragging"] = "true";
  };
  const onPointerMove = (e: ReactPointerEvent<HTMLDivElement>) => {
    if (!dragging.current) return;
    const bench = e.currentTarget.parentElement;
    if (!bench) return;
    const rect = bench.getBoundingClientRect();
    onSplit(clamp(((e.clientX - rect.left) / rect.width) * 100));
  };
  const onPointerUp = (e: ReactPointerEvent<HTMLDivElement>) => {
    dragging.current = false;
    e.currentTarget.dataset["dragging"] = "false";
  };
  const onKey = (e: ReactKeyboardEvent<HTMLDivElement>) => {
    const step = e.shiftKey ? 5 : 1;
    if (e.key === "ArrowLeft") onSplit(clamp(split - step));
    else if (e.key === "ArrowRight") onSplit(clamp(split + step));
    else if (e.key === "Home") onSplit(SPLIT_MIN);
    else if (e.key === "End") onSplit(SPLIT_MAX);
    else return;
    e.preventDefault();
  };
  return (
    <div
      ref={ref}
      className="divider"
      role="separator"
      aria-orientation="vertical"
      aria-label="Resize bench split"
      aria-valuemin={SPLIT_MIN}
      aria-valuemax={SPLIT_MAX}
      aria-valuenow={split}
      aria-valuetext={`left bench ${split} percent`}
      tabIndex={0}
      data-testid="bench-divider"
      onPointerDown={onPointerDown}
      onPointerMove={onPointerMove}
      onPointerUp={onPointerUp}
      onPointerCancel={onPointerUp}
      onKeyDown={onKey}
    />
  );
}

/* ------------------------------------------------------------ mode toggle */

export const MODE_LABELS: Record<BenchMode, string> = {
  saml: "saml",
  scim: "scim",
  webhook: "webhook",
  hris: "hris diff",
  comms: "comms & roi",
  arch: "arch",
};

export function ModeToggle({ mode, onMode }: { mode: BenchMode; onMode: (m: BenchMode) => void }) {
  const refs = useRef<Array<HTMLButtonElement | null>>([]);
  const onKey = (i: number) => (e: ReactKeyboardEvent<HTMLButtonElement>) => {
    const n = BENCH_MODES.length;
    const next = e.key === "ArrowRight" || e.key === "ArrowDown" ? (i + 1) % n : e.key === "ArrowLeft" || e.key === "ArrowUp" ? (i - 1 + n) % n : -1;
    if (next < 0) return;
    e.preventDefault();
    const m = BENCH_MODES[next] as BenchMode;
    onMode(m);
    refs.current[next]?.focus();
  };
  return (
    <div className="detents" role="radiogroup" aria-label="Instrument mode" data-testid="mode-toggle">
      {BENCH_MODES.map((m, i) => (
        <button
          key={m}
          ref={(el) => {
            refs.current[i] = el;
          }}
          type="button"
          role="radio"
          className="detent"
          aria-checked={mode === m}
          tabIndex={mode === m ? 0 : -1}
          data-testid={`mode-tab-${m}`}
          onClick={() => onMode(m)}
          onKeyDown={onKey(i)}
        >
          {MODE_LABELS[m]}
        </button>
      ))}
    </div>
  );
}

/* ------------------------------------------------------------ trace drawer */

export function TraceDrawer({ open, onClose }: { open: boolean; onClose: () => void }) {
  const entries = useTrace();
  const logRef = useRef<HTMLOListElement>(null);
  useEffect(() => {
    if (open && logRef.current) logRef.current.scrollTop = logRef.current.scrollHeight;
  }, [entries, open]);
  if (!open) return null;
  return (
    <section className="drawer" aria-label="Execution trace" data-testid="trace-drawer">
      <div className="panel__bar">
        <h2 className="label">execution trace · {entries.length} lines · sha-256 input digests</h2>
        <div className="row">
          <button type="button" className="key key--quiet" onClick={clearTrace}>
            clear
          </button>
          <button type="button" className="key key--quiet" onClick={onClose}>
            close
          </button>
        </div>
      </div>
      <ol className="drawer__log mono" ref={logRef} role="log" aria-live="off" data-testid="trace-log" tabIndex={0}>
        {entries.map((e) => (
          <li key={e.seq}>
            <span className="muted">{e.at}</span>
            <span>{e.channel}</span>
            <span>
              {e.message}
              {e.digest ? <span className="muted"> · in:{e.digest.slice(0, 16)}</span> : null}
            </span>
          </li>
        ))}
      </ol>
    </section>
  );
}

/* ------------------------------------------------------------ toast */

export interface ToastMessage {
  id: number;
  message: string;
  tone: ToastTone;
}

export function Toast({ toast, onDismiss }: { toast: ToastMessage | null; onDismiss: () => void }) {
  useEffect(() => {
    if (!toast) return;
    const t = setTimeout(onDismiss, 4200);
    return () => clearTimeout(t);
  }, [toast, onDismiss]);
  return (
    <div role="status" aria-live="polite">
      {toast ? (
        <div className="toast" data-testid="toast" key={toast.id}>
          <Chip status={toast.tone === "info" ? "off" : toast.tone}>{toast.tone === "info" ? "note" : undefined}</Chip>
          <p className="body">{toast.message}</p>
          <button type="button" className="key key--quiet" onClick={onDismiss}>
            dismiss
          </button>
        </div>
      ) : null}
    </div>
  );
}

/* ------------------------------------------------------------ dialogs */

export function EvalDialog({ open, onOpenChange, evals }: { open: boolean; onOpenChange: (o: boolean) => void; evals: EvalScorecard | null }) {
  return (
    <Dialog.Root open={open} onOpenChange={(o) => onOpenChange(o)}>
      <Dialog.Portal>
        <Dialog.Backdrop className="backdrop" />
        <Dialog.Popup className="dialog" data-testid="eval-dialog">
          <div className="panel__bar">
            <Dialog.Title className="label">eval suite · 50 golden cases</Dialog.Title>
            <Dialog.Close className="key key--quiet">close</Dialog.Close>
          </div>
          <div className="well">
            <Dialog.Description className="body">
              15 SAML, 15 SCIM, 10 webhook, and 10 email cases, rerun in this browser through the same engines the bench uses. Published numbers come from claims.json.
            </Dialog.Description>
            <dl className="counters">
              <div>
                <dt className="label">claims.json</dt>
                <dd data-claim="eval_pass">{CLAIMS.display.eval_pass}</dd>
              </div>
              <div>
                <dt className="label">in-browser rerun</dt>
                <dd data-testid="eval-live">{evals ? `${evals.passed}/${evals.total}` : "running"}</dd>
              </div>
              <div>
                <dt className="label">fault accuracy</dt>
                <dd data-claim="fault_accuracy">{CLAIMS.display.fault_accuracy}</dd>
              </div>
              <div>
                <dt className="label">pii leak rate</dt>
                <dd data-claim="pii_leak_rate">{CLAIMS.display.pii_leak_rate}</dd>
              </div>
            </dl>
            {evals ? (
              <div className="scroll-x">
                <table className="checks">
                  <thead>
                    <tr>
                      <th scope="col" className="label">metric</th>
                      <th scope="col" className="label">value</th>
                      <th scope="col" className="label">gate</th>
                      <th scope="col" className="label">wilson 95% ci</th>
                      <th scope="col" className="label">state</th>
                    </tr>
                  </thead>
                  <tbody>
                    {evals.metrics.map((m) => (
                      <tr key={m.key} data-testid={`metric-${m.key}`}>
                        <th scope="row" className="body">{m.label}</th>
                        <td className="mono">{m.key === "jargon_free_score" ? m.value.toFixed(2) : pct(m.value, m.key === "pii_leak_rate" ? 2 : 0)}</td>
                        <td className="mono">{m.threshold}</td>
                        <td className="mono">
                          {m.ci_low.toFixed(3)} to {m.ci_high.toFixed(3)}
                        </td>
                        <td>
                          <Chip status={m.passed ? "pass" : "block"} />
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : null}
          </div>
        </Dialog.Popup>
      </Dialog.Portal>
    </Dialog.Root>
  );
}

const TOUR = [
  ["Press the orange key", "It runs this preset's golden path: the event row is selected, its payload loads into the right bench, and the diagnosis runs in the browser."],
  ["Click any queue row", "Each row switches the bench to its instrument (saml, scim, webhook), loads that payload, and diagnoses it. Resolve marks it done and survives reload."],
  ["Edit a live input", "Change a NotOnOrAfter in the SAML XML, one byte of a webhook body, or a manager_id in the HRIS CSV. The verdict, lamps, and counters recompute on every keystroke."],
  ["Reload, then reset", "F5 keeps every edit, resolved row, and signed receipt. Reset Demo wipes local storage and the IndexedDB vault and restores seed 20261207."],
  ["Open the trace", "Press ~ to open the execution trace: every parse, WebCrypto verify, classification, receipt, and storage write with a SHA-256 input digest."],
] as const;

export function TourDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (o: boolean) => void }) {
  return (
    <Dialog.Root open={open} onOpenChange={(o) => onOpenChange(o)}>
      <Dialog.Portal>
        <Dialog.Backdrop className="backdrop" />
        <Dialog.Popup className="dialog" data-testid="tour-dialog">
          <div className="panel__bar">
            <Dialog.Title className="label">guided tour · five steps</Dialog.Title>
            <Dialog.Close className="key key--quiet">close</Dialog.Close>
          </div>
          <div className="well">
            <Dialog.Description className="body">Everything below runs locally on synthetic data.</Dialog.Description>
            <ol style={{ display: "grid", gap: 8 }}>
              {TOUR.map(([t, d], i) => (
                <li key={t} className={cx("recess")}>
                  <p className="title">
                    <span className="mono muted">{i + 1}. </span>
                    {t}
                  </p>
                  <p className="body">{d}</p>
                </li>
              ))}
            </ol>
          </div>
        </Dialog.Popup>
      </Dialog.Portal>
    </Dialog.Root>
  );
}
