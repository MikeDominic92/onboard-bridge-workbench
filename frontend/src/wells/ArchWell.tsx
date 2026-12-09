import { useEffect, useMemo, useState } from "react";
import { useWorkbench } from "../state";
import { CLAIMS } from "../lib/claims";
import { PipelineSvg } from "../views/architecture/PipelineSvg";
import { STAGES, activeAnalyzer, type StageId } from "../views/architecture/stages";
import { Chip, KV, Section } from "../components/bits";

function useWide(): boolean {
  const q = "(min-width: 1280px)";
  const [wide, setWide] = useState(() => window.matchMedia(q).matches);
  useEffect(() => {
    const mql = window.matchMedia(q);
    const on = () => setWide(mql.matches);
    mql.addEventListener("change", on);
    return () => mql.removeEventListener("change", on);
  }, []);
  return wide;
}

const PROOF: Array<{ key: keyof typeof CLAIMS.proof_anchor; label: string; fmt: (n: number) => string }> = [
  { key: "live_b2b_tickets", label: "live b2b tickets", fmt: (n) => String(n) },
  { key: "monthly_throughput_multiple", label: "throughput", fmt: (n) => `${n}x` },
  { key: "zero_edit_rate", label: "zero-edit rate", fmt: (n) => `${Math.round(n * 100)}%` },
  { key: "reopened_tickets", label: "reopened", fmt: (n) => String(n) },
  { key: "kb_pages", label: "kb pages", fmt: (n) => String(n) },
  { key: "audit_receipts", label: "audit receipts", fmt: (n) => String(n) },
  { key: "eval_lab_runs", label: "eval lab runs", fmt: (n) => n.toLocaleString("en-US") },
  { key: "eval_lab_bss", label: "eval lab bss", fmt: (n) => n.toFixed(3) },
];

export function ArchWell() {
  const { profile, tenant, events, evals, receipts } = useWorkbench();
  const wide = useWide();
  const activePath = activeAnalyzer(profile);
  const [selected, setSelected] = useState<StageId>(activePath);
  const stage = STAGES.find((s) => s.id === selected) ?? STAGES[0]!;
  const ctx = useMemo(() => ({ profile, tenant, events, evals, receipts }), [profile, tenant, events, evals, receipts]);
  const metric = stage.metric(ctx);
  const live = stage.live(ctx);

  return (
    <div className="well" data-testid="architecture-view">
      <p className="body">
        Eight deterministic stages: one preset feeds a PII gate, three analyzers produce evidence, a word-limited comms drafter needs a named human approver, and every decision lands in a SHA-256 hash-chained ledger.
      </p>
      <div className="recess arch-recess">
        <PipelineSvg layout={wide ? "horizontal" : "vertical"} selected={selected} onSelect={setSelected} activePath={activePath} />
      </div>

      <div className="split split--2 split--arch">
        <Section label={`stage ${stage.n} of 8 · ${stage.column.toLowerCase()}`} id="arch-stage" aside={<Chip status={live.status} />}>
          <div className="verdict" aria-live="polite" data-testid="arch-inspector">
            <p className="title" data-testid="arch-inspector-title">
              {stage.title.filter(Boolean).join(" ")}
            </p>
            <p className="body">{stage.invariant}</p>
            <KV
              rows={[
                ["metric", `${metric.value} · ${metric.label}`],
                ["input", stage.input],
                ["output", stage.output],
                ["live", live.text],
              ]}
            />
          </div>
        </Section>

        <div className="section">
          <Section label="eval gate · claims.json" id="arch-evals">
            <dl className="counters counters--3" data-testid="arch-eval-panel">
              <div>
                <dt className="label">golden cases</dt>
                <dd data-claim="eval_pass">{CLAIMS.display.eval_pass}</dd>
              </div>
              <div>
                <dt className="label">fault accuracy</dt>
                <dd data-claim="fault_accuracy">{CLAIMS.display.fault_accuracy}</dd>
              </div>
              <div>
                <dt className="label">pii leak rate</dt>
                <dd data-claim="pii_leak_rate">{CLAIMS.display.pii_leak_rate}</dd>
              </div>
              <div>
                <dt className="label">emails ≤ 150 words</dt>
                <dd data-claim="email_word_limit">{CLAIMS.display.email_word_limit}</dd>
              </div>
              <div>
                <dt className="label">brier skill</dt>
                <dd data-claim="brier_skill_score">{CLAIMS.display.brier_skill_score}</dd>
              </div>
              <div>
                <dt className="label">receipt chain</dt>
                <dd data-testid="arch-receipt-chain" title={receipts ? `${receipts.verified}/${receipts.total} receipts verified` : undefined}>
                  SHA-256
                </dd>
              </div>
            </dl>
            <p className="mono muted">
              in-browser rerun: {evals ? `${evals.passed}/${evals.total} · ${evals.gate_passed ? "gate passed" : "gate failed"}` : "running"}
            </p>
          </Section>
          <Section label="production operations proof anchor" id="arch-proof">
            <dl className="counters counters--4" data-testid="arch-proof-panel">
              {PROOF.map((p) => (
                <div key={p.key}>
                  <dt className="label">{p.label}</dt>
                  <dd data-claim={`proof_${p.key}`}>{p.fmt(CLAIMS.proof_anchor[p.key])}</dd>
                </div>
              ))}
            </dl>
          </Section>
        </div>
      </div>
    </div>
  );
}
