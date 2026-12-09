import { useEffect, useMemo, useState } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { Download, FlaskConical, ShieldCheck } from "lucide-react";
import { useWorkbench } from "../state";
import type { Theme } from "../lib/types";
import { downloadText } from "../lib/download";
import { Button, StatusBadge, pct } from "../components/ui";
import { CSS_COLORS, PipelineSvg, VIEWBOX, type DiagramColors } from "./architecture/PipelineSvg";
import { STAGES, activeAnalyzer, type StageId } from "./architecture/stages";

function useMediaQuery(query: string): boolean {
  const [matches, setMatches] = useState(() => (typeof window === "undefined" ? true : window.matchMedia(query).matches));
  useEffect(() => {
    const mql = window.matchMedia(query);
    const on = () => setMatches(mql.matches);
    on();
    mql.addEventListener("change", on);
    return () => mql.removeEventListener("change", on);
  }, [query]);
  return matches;
}

/** Resolve any CSS color (including oklch tokens) into a plain sRGB rgb() string via a 1x1 canvas. */
function resolveColor(cssValue: string): string {
  const probe = document.createElement("span");
  probe.style.color = cssValue;
  probe.style.display = "none";
  document.body.appendChild(probe);
  const computed = getComputedStyle(probe).color;
  probe.remove();
  const canvas = document.createElement("canvas");
  canvas.width = 1;
  canvas.height = 1;
  const ctx = canvas.getContext("2d", { willReadFrequently: true });
  if (!ctx) return computed;
  ctx.clearRect(0, 0, 1, 1);
  ctx.fillStyle = computed;
  ctx.fillRect(0, 0, 1, 1);
  const [r = 0, g = 0, b = 0, a = 255] = ctx.getImageData(0, 0, 1, 1).data;
  return a === 255 ? `rgb(${r}, ${g}, ${b})` : `rgba(${r}, ${g}, ${b}, ${(a / 255).toFixed(3)})`;
}

function resolvedColors(): DiagramColors {
  const out = { ...CSS_COLORS };
  const root = getComputedStyle(document.documentElement);
  for (const key of Object.keys(out) as Array<keyof DiagramColors>) {
    const v = CSS_COLORS[key];
    if (key === "fontSans" || key === "fontMono") {
      const name = v.slice(4, -1);
      out[key] = root.getPropertyValue(name).trim().replace(/"/g, "'") || (key === "fontMono" ? "monospace" : "sans-serif");
    } else {
      out[key] = resolveColor(v);
    }
  }
  return out;
}

/** Production operations proof anchor. Stored as numbers and formatted at render time. */
const PROOF_ANCHOR: Array<{ n: number; format: "int" | "multiple" | "percent" | "ratio"; label: string }> = [
  { n: 122, format: "int", label: "Live B2B tickets" },
  { n: 5, format: "multiple", label: "Monthly throughput" },
  { n: 0.47, format: "percent", label: "Zero-edit rate" },
  { n: 3, format: "int", label: "Reopened" },
  { n: 942, format: "int", label: "KB pages" },
  { n: 231, format: "int", label: "SHA-256 receipts" },
  { n: 1170, format: "int", label: "Eval lab runs" },
  { n: 0.708, format: "ratio", label: "Eval lab BSS" },
];

function formatProof(p: (typeof PROOF_ANCHOR)[number]): string {
  if (p.format === "percent") return `${Math.round(p.n * 100)}%`;
  if (p.format === "multiple") return `${p.n}x`;
  if (p.format === "ratio") return p.n.toFixed(3);
  return p.n.toLocaleString("en-US");
}

/** Split a contract summary ("a · b · c") into chips; never leaves a wrapped leading middle dot. */
const contractParts = (text: string): string[] =>
  text
    .split(/\s+·\s+/)
    .map((t) => t.trim())
    .filter(Boolean);

export function ArchitectureView({ theme }: { theme: Theme }) {
  const wb = useWorkbench();
  const { profile, tenant, events, evals, receipts, notify } = wb;
  const wide = useMediaQuery("(min-width: 1024px)");
  const activePath = activeAnalyzer(profile);
  const [selected, setSelected] = useState<StageId>(activePath);
  const stage = STAGES.find((s) => s.id === selected) ?? STAGES[0]!;
  const ctx = useMemo(() => ({ profile, tenant, events, evals, receipts }), [profile, tenant, events, evals, receipts]);
  const metric = stage.metric(ctx);
  const live = stage.live(ctx);

  const downloadSvg = () => {
    const colors = resolvedColors();
    const vb = VIEWBOX.horizontal;
    const inner = renderToStaticMarkup(
      <PipelineSvg layout="horizontal" colors={colors} selected={selected} activePath={activePath} idPrefix="export" standalone />,
    );
    // Insert an opaque background so the export reads correctly in any viewer.
    const svg = inner.replace(
      /^<svg([^>]*)>/,
      (_m, attrs: string) =>
        `<svg${attrs}><title>OnboardBridge pipeline · ${profile.short_label} preset · ${theme} theme</title><rect x="0" y="0" width="${vb.w}" height="${vb.h}" style="fill:${colors.canvas}"/>`,
    );
    downloadText(`onboardbridge-architecture-${profile.id}-${theme}.svg`, `<?xml version="1.0" encoding="UTF-8"?>\n${svg}\n`, "image/svg+xml");
    notify("Architecture SVG exported with resolved theme colors.", "pass");
  };

  const metrics = evals
    ? [
        {
          label: "Fault accuracy",
          value: pct(evals.fault_accuracy),
          sub: ci(evals, "fault_accuracy"),
        },
        { label: "Email ≤ 150w", value: pct(evals.email_word_limit_compliance), sub: ci(evals, "email_word_limit_compliance") },
        { label: "Jargon-free", value: pct(evals.jargon_free_score), sub: "Gate ≥ 95%" },
        { label: "PII leak rate", value: pct(evals.pii_leak_rate, 2), sub: ci(evals, "pii_leak_rate") },
        { label: "Brier skill", value: evals.brier_skill_score.toFixed(3), sub: "vs. base rate" },
      ]
    : [];

  return (
    <div className="flex min-w-0 flex-col gap-3 lg:gap-4" data-testid="architecture-view">
      <header className="card surface-matte flex min-w-0 flex-wrap items-center justify-between gap-3 px-4 py-3">
        <div className="min-w-0">
          <p className="eyebrow">Architecture &amp; Proof</p>
          <h1 className="text-lg font-semibold tracking-tight text-ink" style={{ textWrap: "balance" }}>
            OnboardBridge: Deterministic B2B Onboarding &amp; Integration Control Plane
          </h1>
        </div>
        <div className="flex min-w-0 flex-wrap items-center gap-2">
          <span className="badge badge-accent" data-testid="arch-preset-pill">
            Preset · {profile.short_label}
          </span>
          <Button variant="primary" icon={<Download aria-hidden className="size-4" />} onClick={downloadSvg} data-testid="arch-download-svg">
            Download Architecture SVG
          </Button>
        </div>
      </header>

      <div className="grid min-w-0 gap-3 lg:grid-cols-[minmax(0,1fr)_340px] lg:gap-4">
        <section className="card surface-matte flex min-w-0 flex-col justify-center px-3 py-5 lg:py-11" aria-label="Interactive pipeline graph">
          <PipelineSvg
            layout={wide ? "horizontal" : "vertical"}
            selected={selected}
            onSelect={setSelected}
            activePath={activePath}
          />
        </section>

        <aside className="card surface-matte flex min-w-0 flex-col gap-3 p-4" aria-live="polite" data-testid="arch-inspector">
          <div className="flex min-w-0 items-start justify-between gap-2">
            <div className="min-w-0">
              <p className="eyebrow tabular-nums">
                Stage {String(stage.n).padStart(2, "0")} / 08 · {stage.column}
              </p>
              <h2 className="text-base font-semibold tracking-tight text-ink" data-testid="arch-inspector-title">
                {stage.title.filter(Boolean).join(" ")}
              </h2>
            </div>
            <StatusBadge status={live.status} label={live.status === "pass" ? "Healthy" : live.status === "warn" ? "Watch" : "Blocking"} />
          </div>
          <p className="text-sm text-ink-2" style={{ textWrap: "pretty" }}>
            {stage.invariant}
          </p>
          <div className="inset px-3 py-2">
            <p className="text-xs font-medium text-muted">Verified metric</p>
            <p className="kpi text-xl font-semibold tabular-nums text-accent-text">{metric.value}</p>
            <p className="text-xs text-muted tabular-nums">{metric.label}</p>
          </div>
          <dl className="grid min-w-0 text-xs" data-testid="arch-contract">
            <div className="min-w-0 pb-2">
              <dt className="font-medium text-muted">Input</dt>
              <dd className="mono mt-0.5 break-words text-ink">{stage.input}</dd>
            </div>
            <div className="min-w-0 border-t border-line pt-2">
              <dt className="font-medium text-muted">Output</dt>
              <dd className="mt-1 flex min-w-0 flex-wrap gap-1">
                {contractParts(stage.output).map((part) => (
                  <span key={part} className="mono inset max-w-full break-words px-1.5 py-0.5 text-[11px] leading-snug text-ink">
                    {part}
                  </span>
                ))}
              </dd>
            </div>
          </dl>
          <p className="text-xs text-ink-2 tabular-nums">
            <span className="font-medium text-muted">Live · {profile.short_label}: </span>
            {live.text}
          </p>
        </aside>
      </div>

      <div className="grid min-w-0 gap-3 lg:grid-cols-2 lg:gap-4">
        <section className="card surface-matte min-w-0 px-4 py-3 lg:py-5" aria-labelledby="arch-eval-title" data-testid="arch-eval-panel">
          <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
            <h2 id="arch-eval-title" className="flex items-center gap-2 text-sm font-semibold text-ink">
              <FlaskConical aria-hidden className="size-4 text-accent-text" />
              OnboardBridge Statistical Eval Gate
              <span className="font-normal text-muted tabular-nums">
                ({evals ? `${evals.passed}/${evals.total}` : "…"} Golden Suite)
              </span>
            </h2>
            {evals ? <StatusBadge status={evals.gate_passed ? "pass" : "block"} label={evals.gate_passed ? "Gate passed" : "Gate failed"} /> : null}
          </div>
          <dl className="grid grid-cols-2 gap-x-3 gap-y-2 sm:grid-cols-5">
            {metrics.map((m) => (
              <div key={m.label} className="min-w-0">
                <dt className="text-xs font-medium text-muted">{m.label}</dt>
                <dd className="kpi text-lg font-semibold tabular-nums text-ink">{m.value}</dd>
                <dd className="whitespace-nowrap text-[11px] text-muted tabular-nums">{m.sub}</dd>
              </div>
            ))}
          </dl>
        </section>

        <section className="card surface-matte min-w-0 px-4 py-3 lg:py-5" aria-labelledby="arch-proof-title" data-testid="arch-proof-panel">
          <h2 id="arch-proof-title" className="mb-2 flex items-center gap-2 text-sm font-semibold text-ink">
            <ShieldCheck aria-hidden className="size-4 text-accent-text" />
            Verified Production Operations Proof Anchor
          </h2>
          <ul className="grid grid-cols-2 gap-x-3 gap-y-2 sm:grid-cols-4">
            {PROOF_ANCHOR.map((p) => (
              <li key={p.label} className="min-w-0">
                <p className="kpi text-lg font-semibold tabular-nums text-ink">{formatProof(p)}</p>
                <p className="text-xs text-muted">{p.label}</p>
              </li>
            ))}
          </ul>
        </section>
      </div>
    </div>
  );
}

function ci(evals: { metrics: Array<{ key: string; ci_low: number; ci_high: number }> }, key: string): string {
  const m = evals.metrics.find((x) => x.key === key);
  return m ? `CI ${pct(m.ci_low, 1)} to ${pct(m.ci_high, 1)}` : "Wilson 95% CI";
}
