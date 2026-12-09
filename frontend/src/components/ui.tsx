import { useEffect, useRef, useState, type ButtonHTMLAttributes, type ReactNode } from "react";
import { faultPlain } from "../lib/glance";
import { Check, CircleAlert, CircleCheck, CircleX, ClipboardCopy, Download, LoaderCircle } from "lucide-react";
import { copyText, downloadText } from "../lib/download";
import type { Status } from "../lib/types";

export function cx(...parts: Array<string | false | null | undefined>): string {
  return parts.filter(Boolean).join(" ");
}

type Variant = "primary" | "secondary" | "ghost" | "danger";

export function Button({
  variant = "secondary",
  busy = false,
  icon,
  children,
  className,
  type = "button",
  ...rest
}: ButtonHTMLAttributes<HTMLButtonElement> & { variant?: Variant; busy?: boolean; icon?: ReactNode }) {
  return (
    <button
      type={type}
      className={cx("btn", `btn-${variant}`, (icon || busy) && children ? "btn-lead" : null, className)}
      aria-busy={busy || undefined}
      {...rest}
    >
      {busy ? <LoaderCircle aria-hidden className="size-4 animate-spin" /> : icon}
      {children}
    </button>
  );
}

const STATUS_ICON = { pass: CircleCheck, warn: CircleAlert, block: CircleX } as const;
const STATUS_TEXT = { pass: "OK", warn: "At risk", block: "Blocked" } as const;

export function StatusBadge({ status, label, className }: { status: Status; label?: string; className?: string }) {
  const Icon = STATUS_ICON[status];
  return (
    <span className={cx("badge", `badge-${status}`, className)}>
      <Icon aria-hidden className="size-3.5" strokeWidth={2.25} />
      {label ?? STATUS_TEXT[status]}
    </span>
  );
}

export function Card({
  children,
  className,
  as: Tag = "section",
  ...rest
}: {
  children: ReactNode;
  className?: string;
  as?: "section" | "div" | "article" | "aside";
  "aria-labelledby"?: string;
  "aria-label"?: string;
}) {
  return (
    <Tag className={cx("card surface-matte", className)} {...rest}>
      {children}
    </Tag>
  );
}

export function CardHeader({
  title,
  eyebrow,
  id,
  actions,
  actionsClassName,
  description,
}: {
  title: ReactNode;
  eyebrow?: ReactNode;
  id?: string;
  actions?: ReactNode;
  actionsClassName?: string;
  description?: ReactNode;
}) {
  return (
    <div className="flex flex-wrap items-start justify-between gap-3">
      <div className="min-w-0">
        {eyebrow ? <p className="eyebrow mb-1">{eyebrow}</p> : null}
        <h2 id={id} className="text-sm font-semibold text-ink">
          {title}
        </h2>
        {description ? <p className="mt-1 text-sm text-ink-2">{description}</p> : null}
      </div>
      {actions ? <div className={cx("flex min-w-0 max-w-full flex-wrap items-center gap-2", actionsClassName)}>{actions}</div> : null}
    </div>
  );
}

export function Kpi({
  label,
  value,
  sub,
  tone,
  size = "md",
}: {
  label: ReactNode;
  value: ReactNode;
  sub?: ReactNode;
  tone?: Status | "accent";
  size?: "sm" | "md" | "lg";
}) {
  const toneClass =
    tone === "pass"
      ? "text-pass"
      : tone === "warn"
        ? "text-warn"
        : tone === "block"
          ? "text-block"
          : tone === "accent"
            ? "text-accent-text"
            : "text-ink";
  const sizeClass = size === "lg" ? "text-2xl" : size === "sm" ? "text-base" : "text-xl";
  return (
    <div className="min-w-0">
      <dt className="text-xs font-medium text-muted">{label}</dt>
      <dd className={cx("kpi mt-0.5 font-semibold tabular-nums", sizeClass, toneClass)}>{value}</dd>
      {sub ? <dd className="mt-0.5 text-xs text-muted tabular-nums">{sub}</dd> : null}
    </div>
  );
}

export function Field({ label, htmlFor, children, hint }: { label: string; htmlFor: string; children: ReactNode; hint?: ReactNode }) {
  return (
    <div className="min-w-0">
      <label className="field-label" htmlFor={htmlFor} id={`${htmlFor}-label`}>
        {label}
      </label>
      {children}
      {hint ? <p className="mt-1 text-xs text-muted">{hint}</p> : null}
    </div>
  );
}

export function Segmented<T extends string>({
  label,
  value,
  options,
  onChange,
  className,
}: {
  label: string;
  value: T;
  options: Array<{ value: T; label: string; icon?: ReactNode; count?: number; testId?: string }>;
  onChange: (v: T) => void;
  /** Layout override for the group container (defaults to an inline joined row). */
  className?: string;
}) {
  return (
    <div role="group" aria-label={label} className={cx("seg", className)}>
      {options.map((o) => (
        <button
          key={o.value}
          type="button"
          aria-pressed={value === o.value}
          onClick={() => onChange(o.value)}
          className="seg-btn"
          data-testid={o.testId}
        >
          {o.icon}
          {o.label}
          {o.count === undefined ? null : <span className="seg-count">{o.count}</span>}
        </button>
      ))}
    </div>
  );
}

/** Flat hairline panel with a banded title row. */
export function Panel({
  title,
  sub,
  id,
  actions,
  children,
  className,
  bodyClassName,
  testId,
}: {
  title: ReactNode;
  sub?: ReactNode;
  id?: string;
  actions?: ReactNode;
  children?: ReactNode;
  className?: string;
  bodyClassName?: string;
  testId?: string;
}) {
  return (
    <section className={cx("panel", className)} aria-labelledby={id} data-testid={testId}>
      <header className="panel-head">
        <div className="min-w-0">
          <h2 id={id} className="panel-title">
            {title}
          </h2>
          {sub ? <p className="panel-sub">{sub}</p> : null}
        </div>
        {actions ? <div className="flex min-w-0 max-w-full flex-wrap items-center gap-2">{actions}</div> : null}
      </header>
      {children === undefined ? null : <div className={cx("panel-body", bodyClassName)}>{children}</div>}
    </section>
  );
}

const IS_MAC = typeof navigator !== "undefined" && /Mac|iPhone|iPad/i.test(navigator.platform || navigator.userAgent);
export const MOD_KEY = IS_MAC ? "⌘" : "Ctrl";

/** Keyboard hint for the global Cmd/Ctrl+Enter diagnostic shortcut. */
export function RunHint() {
  return (
    <span className="kbd max-lg:hidden" aria-hidden>
      {MOD_KEY}
      <span>↵</span>
    </span>
  );
}

function useFlash(ms = 1600): [boolean, () => void] {
  const [on, setOn] = useState(false);
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);
  useEffect(() => () => {
    if (timer.current) clearTimeout(timer.current);
  }, []);
  return [
    on,
    () => {
      setOn(true);
      if (timer.current) clearTimeout(timer.current);
      timer.current = setTimeout(() => setOn(false), ms);
    },
  ];
}

/** One-click field output: copies text and confirms inline (no modal, no toast hunt). */
export function CopyButton({
  label,
  text,
  testId,
  icon,
  variant = "secondary",
}: {
  label: string;
  text: () => string | Promise<string>;
  testId?: string;
  icon?: ReactNode;
  variant?: Variant;
}) {
  const [done, flash] = useFlash();
  const [failed, setFailed] = useState(false);
  return (
    <Button
      variant={variant}
      data-testid={testId}
      data-done={done || undefined}
      icon={done ? <Check aria-hidden className="size-4" /> : (icon ?? <ClipboardCopy aria-hidden className="size-4" />)}
      onClick={async () => {
        const ok = await copyText(await text());
        setFailed(!ok);
        if (ok) flash();
      }}
    >
      <span aria-live="polite">{done ? "Copied" : failed ? "Clipboard blocked" : label}</span>
    </Button>
  );
}

/** One-click file output with the same inline confirmation as CopyButton. */
export function DownloadButton({
  label,
  file,
  testId,
  variant = "secondary",
}: {
  label: string;
  file: () => { name: string; text: string; type: string } | Promise<{ name: string; text: string; type: string }>;
  testId?: string;
  variant?: Variant;
}) {
  const [done, flash] = useFlash();
  return (
    <Button
      variant={variant}
      data-testid={testId}
      data-done={done || undefined}
      icon={done ? <Check aria-hidden className="size-4" /> : <Download aria-hidden className="size-4" />}
      onClick={async () => {
        const f = await file();
        downloadText(f.name, f.text, f.type);
        flash();
      }}
    >
      <span aria-live="polite">{done ? "Downloaded" : label}</span>
    </Button>
  );
}

export function Hash({ value, chars = 12, title }: { value: string; chars?: number; title?: string }) {
  const short = value.length > chars * 2 + 1 ? `${value.slice(0, chars)}…${value.slice(-4)}` : value;
  return (
    <span className="hash text-ink-2" title={title ?? value}>
      {short}
    </span>
  );
}

export function ErrorNote({ title, children, code }: { title: string; children: ReactNode; code?: string }) {
  return (
    <div role="alert" className="rounded-m border border-line bg-block-bg p-3 text-block">
      <p className="flex flex-wrap items-center gap-2 text-sm font-semibold">
        <CircleX aria-hidden className="size-4" />
        {title}
        {code ? <span className="mono text-xs font-medium">{code}</span> : null}
      </p>
      <p className="mt-1 text-sm">{children}</p>
    </div>
  );
}

export function EmptyState({ icon, title, children }: { icon: ReactNode; title: string; children?: ReactNode }) {
  return (
    <div className="inset flex flex-col items-center justify-center gap-2 px-5 py-8 text-center">
      <span className="text-muted" aria-hidden>
        {icon}
      </span>
      <p className="text-sm font-semibold text-ink">{title}</p>
      {children ? <p className="max-w-md text-sm text-ink-2">{children}</p> : null}
    </div>
  );
}

export function formatSeconds(s: number): string {
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  const r = s % 60;
  return `${m}m ${String(r).padStart(2, "0")}s`;
}

export function pct(v: number, digits = 0): string {
  return `${(v * 100).toFixed(digits)}%`;
}

/** Plain-English headline for a fault code, with the technical tag kept small alongside. */
export function PlainHeadline({ code }: { code: string }) {
  const plain = faultPlain(code);
  if (!plain) return null;
  return (
    <p className="flex flex-wrap items-center gap-x-2 gap-y-1 text-[0.9375rem] font-semibold text-ink" data-testid="plain-headline">
      {plain.headline}
      <span className="badge badge-neutral mono font-medium">{plain.tag}</span>
    </p>
  );
}
