import type { KeyboardEvent } from "react";
import { STAGES, type StageId } from "./stages";

/** Color slots for the diagram. On screen they are CSS variables; on export, resolved sRGB values. */
export interface DiagramColors {
  canvas: string;
  card: string;
  inset: string;
  ink: string;
  ink2: string;
  muted: string;
  line: string;
  lineStrong: string;
  accent: string;
  accentSoft: string;
  accentText: string;
  onAccent: string;
  pass: string;
  passBg: string;
  fontSans: string;
  fontMono: string;
}

export const CSS_COLORS: DiagramColors = {
  canvas: "var(--surface-canvas)",
  card: "var(--surface-card)",
  inset: "var(--surface-inset)",
  ink: "var(--ink-primary)",
  ink2: "var(--ink-secondary)",
  muted: "var(--ink-muted)",
  line: "var(--border-subtle)",
  lineStrong: "var(--border-strong)",
  accent: "var(--accent-primary)",
  accentSoft: "var(--accent-primary-soft)",
  accentText: "var(--accent-text)",
  onAccent: "var(--ink-on-accent)",
  pass: "var(--status-pass-fg)",
  passBg: "var(--status-pass-bg)",
  fontSans: "var(--font-sans)",
  fontMono: "var(--font-mono)",
};

export type Layout = "horizontal" | "vertical";

interface Box {
  x: number;
  y: number;
  w: number;
  h: number;
}

const H_W = 148;
const H_GAP = 44;
const H_X = (col: number) => 6 + col * (H_W + H_GAP);
const H_MID = 214;
const H_NODE_H = 96;

const H_BOXES: Record<StageId, Box> = {
  profile: { x: H_X(0), y: H_MID - 48, w: H_W, h: H_NODE_H },
  store: { x: H_X(1), y: H_MID - 48, w: H_W, h: H_NODE_H },
  pii: { x: H_X(2), y: H_MID - 48, w: H_W, h: H_NODE_H },
  saml: { x: H_X(3), y: H_MID - 48 - 114, w: H_W, h: H_NODE_H },
  scim: { x: H_X(3), y: H_MID - 48, w: H_W, h: H_NODE_H },
  webhook: { x: H_X(3), y: H_MID - 48 + 114, w: H_W, h: H_NODE_H },
  comms: { x: H_X(4), y: H_MID - 48, w: H_W, h: H_NODE_H },
  ledger: { x: H_X(5), y: H_MID - 48, w: H_W, h: H_NODE_H },
};

const V_W = 336;
const V_H = 60;
const V_BOXES: Record<StageId, Box> = {
  profile: { x: 12, y: 12, w: V_W, h: V_H },
  store: { x: 12, y: 98, w: V_W, h: V_H },
  pii: { x: 12, y: 184, w: V_W, h: V_H },
  saml: { x: 22, y: 296, w: V_W - 20, h: V_H },
  scim: { x: 22, y: 364, w: V_W - 20, h: V_H },
  webhook: { x: 22, y: 432, w: V_W - 20, h: V_H },
  comms: { x: 12, y: 528, w: V_W, h: V_H },
  ledger: { x: 12, y: 614, w: V_W, h: V_H },
};

export const VIEWBOX: Record<Layout, { w: number; h: number }> = {
  horizontal: { w: 1120, h: 420 },
  vertical: { w: 360, h: 686 },
};

interface Edge {
  id: string;
  from: StageId;
  to: StageId;
}

const EDGES: Edge[] = [
  { id: "e-profile-store", from: "profile", to: "store" },
  { id: "e-store-pii", from: "store", to: "pii" },
  { id: "e-pii-saml", from: "pii", to: "saml" },
  { id: "e-pii-scim", from: "pii", to: "scim" },
  { id: "e-pii-webhook", from: "pii", to: "webhook" },
  { id: "e-saml-comms", from: "saml", to: "comms" },
  { id: "e-scim-comms", from: "scim", to: "comms" },
  { id: "e-webhook-comms", from: "webhook", to: "comms" },
  { id: "e-comms-ledger", from: "comms", to: "ledger" },
];

function hPath(e: Edge): string {
  const a = H_BOXES[e.from];
  const b = H_BOXES[e.to];
  const x1 = a.x + a.w;
  const y1 = a.y + a.h / 2;
  const x2 = b.x - 7;
  const y2 = b.y + b.h / 2;
  if (y1 === y2) return `M ${x1} ${y1} L ${x2} ${y2}`;
  const dx = (x2 - x1) * 0.55;
  return `M ${x1} ${y1} C ${x1 + dx} ${y1} ${x2 - dx} ${y2} ${x2} ${y2}`;
}

const V_GROUP = { x: 4, y: 270, w: 352, h: 232 };

function vPath(e: Edge): string | null {
  const isAnalyzer = (s: StageId) => s === "saml" || s === "scim" || s === "webhook";
  if (isAnalyzer(e.from) && e.to === "comms") {
    if (e.from !== "webhook") return null;
    return `M 180 ${V_GROUP.y + V_GROUP.h} L 180 ${V_BOXES.comms.y - 7}`;
  }
  if (e.from === "pii" && isAnalyzer(e.to)) {
    if (e.to !== "saml") return null;
    return `M 180 ${V_BOXES.pii.y + V_H} L 180 ${V_GROUP.y - 7}`;
  }
  const a = V_BOXES[e.from];
  const b = V_BOXES[e.to];
  return `M 180 ${a.y + a.h} L 180 ${b.y - 7}`;
}

const COLUMNS: Array<{ label: string; x: number; w: number }> = [
  { label: "INGEST", x: H_X(0), w: H_X(1) + H_W - H_X(0) },
  { label: "REDACT", x: H_X(2), w: H_W },
  { label: "ANALYZE", x: H_X(3), w: H_W },
  { label: "COMMUNICATE", x: H_X(4), w: H_W },
  { label: "GOVERN", x: H_X(5), w: H_W },
];

export function PipelineSvg({
  layout,
  colors = CSS_COLORS,
  selected,
  onSelect,
  activePath,
  idPrefix = "arch",
  standalone = false,
}: {
  layout: Layout;
  colors?: DiagramColors;
  selected?: StageId | null;
  onSelect?: (id: StageId) => void;
  activePath: StageId;
  idPrefix?: string;
  standalone?: boolean;
}) {
  const vb = VIEWBOX[layout];
  const boxes = layout === "horizontal" ? H_BOXES : V_BOXES;
  const interactive = Boolean(onSelect);
  const activeNodes = new Set<StageId>(["profile", "store", "pii", activePath, "comms", "ledger"]);
  const isActiveEdge = (e: Edge) => activeNodes.has(e.from) && activeNodes.has(e.to);
  const arrow = `${idPrefix}-arrow`;
  const arrowActive = `${idPrefix}-arrow-active`;

  const onKey = (id: StageId) => (ev: KeyboardEvent<SVGGElement>) => {
    if (ev.key === "Enter" || ev.key === " ") {
      ev.preventDefault();
      onSelect?.(id);
    }
  };

  const content = (
    <>
      <defs>
        <marker id={arrow} viewBox="0 0 10 10" refX="1" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
          <path d="M 0 0 L 10 5 L 0 10 z" style={{ fill: colors.lineStrong }} />
        </marker>
        <marker id={arrowActive} viewBox="0 0 10 10" refX="1" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
          <path d="M 0 0 L 10 5 L 0 10 z" style={{ fill: colors.accentText }} />
        </marker>
      </defs>

      {layout === "horizontal"
        ? COLUMNS.map((c) => (
            <g key={c.label} aria-hidden="true">
              <text
                x={c.x + c.w / 2}
                y={22}
                textAnchor="middle"
                style={{ fill: colors.muted, fontFamily: colors.fontSans, fontSize: 11, fontWeight: 700, letterSpacing: "0.12em" }}
              >
                {c.label}
              </text>
              <line x1={c.x + 8} x2={c.x + c.w - 8} y1={32} y2={32} style={{ stroke: colors.line, strokeWidth: 1 }} />
            </g>
          ))
        : null}

      {layout === "vertical" ? (
        <g aria-hidden="true">
          <rect
            x={V_GROUP.x}
            y={V_GROUP.y}
            width={V_GROUP.w}
            height={V_GROUP.h}
            rx={12}
            style={{ fill: "none", stroke: colors.lineStrong, strokeWidth: 1, strokeDasharray: "4 4" }}
          />
          <text x={22} y={V_GROUP.y + 18} style={{ fill: colors.muted, fontFamily: colors.fontSans, fontSize: 11, fontWeight: 700, letterSpacing: "0.1em" }}>
            PARALLEL ANALYZERS → EVIDENCE BUNDLE
          </text>
        </g>
      ) : null}

      <g aria-hidden="true">
        {EDGES.map((e) => {
          const d = layout === "horizontal" ? hPath(e) : vPath(e);
          if (!d) return null;
          const active = layout === "horizontal" ? isActiveEdge(e) : true;
          const incident = selected && (e.from === selected || e.to === selected);
          return (
            <g key={e.id} data-edge={e.id} data-active={active ? "true" : "false"}>
              {active ? <path d={d} style={{ fill: "none", stroke: colors.accentSoft, strokeWidth: 6, strokeLinecap: "round" }} /> : null}
              <path
                d={d}
                className={active && !standalone ? "arch-flow" : undefined}
                markerEnd={`url(#${active ? arrowActive : arrow})`}
                style={{
                  fill: "none",
                  stroke: active ? colors.accentText : colors.lineStrong,
                  strokeWidth: incident ? 2.75 : active ? 2 : 1.5,
                  strokeDasharray: active ? "6 8" : undefined,
                  strokeLinecap: "round",
                }}
              />
            </g>
          );
        })}
      </g>

      {STAGES.map((s) => {
        const b = boxes[s.id];
        const isSel = selected === s.id;
        const onPath = activeNodes.has(s.id);
        const num = String(s.n).padStart(2, "0");
        const label = `Stage ${s.n} of 8: ${s.title.filter(Boolean).join(" ")}. ${s.tag}.`;
        const nodeProps = interactive
          ? {
              role: "button",
              tabIndex: 0,
              "aria-pressed": isSel,
              "aria-label": label,
              onClick: () => onSelect?.(s.id),
              onKeyDown: onKey(s.id),
              "data-testid": `arch-node-${s.id}`,
            }
          : {};
        return (
          <g key={s.id} className={interactive ? "arch-node" : undefined} {...nodeProps}>
            <rect
              className="arch-node-ring"
              x={b.x - 4}
              y={b.y - 4}
              width={b.w + 8}
              height={b.h + 8}
              rx={14}
              style={{ fill: "none", stroke: "transparent", strokeWidth: 0 }}
            />
            <rect
              className="arch-node-bg"
              x={b.x}
              y={b.y}
              width={b.w}
              height={b.h}
              rx={10}
              style={{
                fill: isSel ? colors.accentSoft : colors.card,
                stroke: isSel ? colors.accentText : onPath ? colors.accentText : colors.lineStrong,
                strokeWidth: isSel ? 2 : onPath ? 1.25 : 1,
              }}
            />
            {layout === "horizontal" ? (
              <>
                <text x={b.x + 12} y={b.y + 21} style={{ fill: colors.muted, fontFamily: colors.fontMono, fontSize: 11, fontWeight: 500 }}>
                  {num}
                </text>
                <circle cx={b.x + b.w - 15} cy={b.y + 17} r={4} style={{ fill: onPath ? colors.accentText : colors.pass }} />
                <text style={{ fill: colors.ink, fontFamily: colors.fontSans, fontSize: 14, fontWeight: 600 }}>
                  <tspan x={b.x + 12} y={b.y + 44}>
                    {s.title[0]}
                  </tspan>
                  {s.title[1] ? (
                    <tspan x={b.x + 12} y={b.y + 61}>
                      {s.title[1]}
                    </tspan>
                  ) : null}
                </text>
                <text x={b.x + 12} y={b.y + 84} style={{ fill: colors.muted, fontFamily: colors.fontSans, fontSize: 11.5, fontWeight: 500 }}>
                  {s.tag}
                </text>
              </>
            ) : (
              <>
                <text x={b.x + 14} y={b.y + 26} style={{ fill: colors.muted, fontFamily: colors.fontMono, fontSize: 12, fontWeight: 500 }}>
                  {num}
                </text>
                <text x={b.x + 42} y={b.y + 26} style={{ fill: colors.ink, fontFamily: colors.fontSans, fontSize: 15, fontWeight: 600 }}>
                  {s.title.filter(Boolean).join(" ")}
                </text>
                <text x={b.x + 42} y={b.y + 46} style={{ fill: colors.muted, fontFamily: colors.fontSans, fontSize: 12.5, fontWeight: 500 }}>
                  {s.tag}
                </text>
                <circle cx={b.x + b.w - 18} cy={b.y + b.h / 2} r={4.5} style={{ fill: onPath ? colors.accentText : colors.pass }} />
              </>
            )}
          </g>
        );
      })}

      {layout === "horizontal" ? (
        <g aria-hidden="true" transform="translate(6 404)">
          <line x1={0} x2={26} y1={0} y2={0} style={{ stroke: colors.accentText, strokeWidth: 2, strokeDasharray: "6 8" }} />
          <text x={34} y={4} style={{ fill: colors.ink2, fontFamily: colors.fontSans, fontSize: 11.5 }}>
            Active preset path
          </text>
          <line x1={164} x2={190} y1={0} y2={0} style={{ stroke: colors.lineStrong, strokeWidth: 1.5 }} />
          <text x={198} y={4} style={{ fill: colors.ink2, fontFamily: colors.fontSans, fontSize: 11.5 }}>
            Available path
          </text>
          {interactive ? (
            <text x={1108} y={4} textAnchor="end" style={{ fill: colors.muted, fontFamily: colors.fontSans, fontSize: 11.5 }}>
              Select any stage to inspect its contract
            </text>
          ) : null}
        </g>
      ) : null}
    </>
  );

  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      viewBox={`0 0 ${vb.w} ${vb.h}`}
      width={standalone ? vb.w : "100%"}
      height={standalone ? vb.h : undefined}
      role={interactive ? "group" : "img"}
      aria-label={`OnboardBridge pipeline: ${STAGES.length} stages from profile switcher to SHA-256 ledger`}
      className="block h-auto w-full"
      data-testid={interactive ? `arch-svg-${layout}` : undefined}
    >
      {content}
    </svg>
  );
}
