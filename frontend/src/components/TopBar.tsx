import { useState } from "react";
import { Popover } from "@base-ui/react/popover";
import { Tabs } from "@base-ui/react/tabs";
import { FlaskConical, Gauge, Moon, PlayCircle, RotateCcw, Sun, Waypoints } from "lucide-react";
import type { ApiMode, EvalScorecard, Profile, ProfileId, ReceiptVerifyResult, Theme, ViewId } from "../lib/types";
import { MOD_KEY, cx } from "./ui";

export interface HeaderTab {
  id: ViewId;
  label: string;
  short: string;
}

export function TopBar({
  tabs,
  profiles,
  profileId,
  onProfileChange,
  theme,
  onToggleTheme,
  mode,
  evals,
  receipts,
  onReset,
  resetting,
  onOpenTour,
  onOpenEvals,
}: {
  tabs: HeaderTab[];
  profiles: Profile[];
  profileId: ProfileId;
  onProfileChange: (id: ProfileId) => void;
  theme: Theme;
  onToggleTheme: () => void;
  mode: ApiMode | null;
  evals: EvalScorecard | null;
  receipts: ReceiptVerifyResult | null;
  onReset: () => void;
  resetting: boolean;
  onOpenTour: () => void;
  onOpenEvals: () => void;
}) {
  const nextMode = theme === "dark" ? "Day" : "Night";
  return (
    <header className="app-header glass glass-rim" data-testid="topbar">
      <div className="app-header-inner mx-auto w-full max-w-[1440px] px-3 sm:px-6">
        <div className="hdr-brand flex min-w-0 items-center gap-2">
          <span aria-hidden className="brand-mark">
            <Waypoints className="size-4" strokeWidth={2.25} />
          </span>
          <p className="truncate text-sm font-bold text-ink">OnboardBridge</p>
        </div>

        <div className="hdr-profile flex min-w-0 items-center gap-2">
          <label htmlFor="profile-switcher" className="text-xs font-medium whitespace-nowrap text-muted max-sm:sr-only">
            Tenant
          </label>
          <select
            id="profile-switcher"
            data-testid="profile-switcher"
            className="control min-w-0 sm:max-w-[17rem]"
            value={profileId}
            onChange={(e) => onProfileChange(e.target.value as ProfileId)}
          >
            {profiles.map((p) => (
              <option key={p.id} value={p.id}>
                {p.label}
              </option>
            ))}
          </select>
        </div>

        <Tabs.List aria-label="Workspace views" className="hdr-tabs tab-list">
          {tabs.map(({ id, label, short }) => (
            <Tabs.Tab key={id} value={id} className="tab" data-testid={`tab-${id}`}>
              <span className="sm:hidden">{short}</span>
              <span className="max-sm:hidden">{label}</span>
            </Tabs.Tab>
          ))}
          <Tabs.Indicator className="tab-indicator" />
        </Tabs.List>

        <div className="hdr-right flex items-center gap-1">
          <LabControls
            mode={mode}
            evals={evals}
            receipts={receipts}
            onReset={onReset}
            resetting={resetting}
            onOpenTour={onOpenTour}
            onOpenEvals={onOpenEvals}
          />
          <button
            type="button"
            className="btn btn-ghost px-0"
            onClick={onToggleTheme}
            data-testid="theme-toggle"
            title={`Switch to ${nextMode} mode`}
          >
            {theme === "dark" ? <Sun aria-hidden className="size-4" /> : <Moon aria-hidden className="size-4" />}
            <span className="sr-only">Switch to {nextMode} mode</span>
          </button>
        </div>
      </div>
    </header>
  );
}

function LabControls({
  mode,
  evals,
  receipts,
  onReset,
  resetting,
  onOpenTour,
  onOpenEvals,
}: {
  mode: ApiMode | null;
  evals: EvalScorecard | null;
  receipts: ReceiptVerifyResult | null;
  onReset: () => void;
  resetting: boolean;
  onOpenTour: () => void;
  onOpenEvals: () => void;
}) {
  const [open, setOpen] = useState(false);
  const live = mode === "live";
  const then = (fn: () => void) => () => {
    setOpen(false);
    fn();
  };
  return (
    <Popover.Root open={open} onOpenChange={setOpen}>
      <Popover.Trigger
        className={cx("btn btn-ghost btn-lead", "max-sm:px-0")}
        data-testid="lab-controls"
        data-api-mode={mode ?? "detecting"}
      >
        <FlaskConical aria-hidden className="size-4" />
        <span className="max-sm:sr-only">Lab Controls</span>
      </Popover.Trigger>
      <Popover.Portal>
        <Popover.Positioner side="bottom" align="end" sideOffset={6} collisionPadding={12} className="z-50">
          <Popover.Popup className="popover-popup glass glass-float glass-rim" data-testid="lab-controls-popup">
            <div className="border-b border-line px-3.5 py-3">
              <Popover.Title className="text-sm font-semibold text-ink">Lab Controls</Popover.Title>
              <Popover.Description className="mt-0.5 text-xs text-muted">
                Sandbox tooling for demos and QA. None of it touches a real tenant.
              </Popover.Description>
            </div>
            <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-3 gap-y-1.5 border-b border-line px-3.5 py-3 text-xs">
              <dt className="text-muted">Sandbox</dt>
              <dd className="text-right font-medium text-ink" data-testid="api-mode" data-mode={mode ?? "detecting"}>
                {mode === null ? "Detecting API…" : live ? "Live API" : "Standalone preview"}
              </dd>
              <dt className="text-muted">Seed</dt>
              <dd className="mono text-right text-ink">20261207</dd>
              <dt className="text-muted">Receipt chain</dt>
              <dd className={cx("mono text-right", receipts?.valid === false ? "text-block" : "text-ink")}>
                {receipts ? (receipts.valid ? `valid ${receipts.verified}/${receipts.total}` : `broken at #${receipts.broken_at}`) : "…"}
              </dd>
            </dl>
            <div className="py-1">
              <button type="button" className="menu-item" onClick={then(onOpenTour)} data-testid="open-tour">
                <PlayCircle aria-hidden className="size-4" />
                90s Guided Tour
              </button>
              <button type="button" className="menu-item" onClick={then(onOpenEvals)} data-testid="open-evals">
                <Gauge aria-hidden className="size-4" />
                <span className="min-w-0 flex-1">Eval Suite</span>
                <span className="mono text-xs font-medium text-muted tabular-nums">
                  {evals ? `${evals.passed}/${evals.total}` : "…"}
                </span>
              </button>
              <button
                type="button"
                className="menu-item"
                onClick={then(onReset)}
                disabled={resetting}
                data-testid="reset-demo"
              >
                <RotateCcw aria-hidden className="size-4" />
                Reset Workspace
              </button>
            </div>
            <p className="border-t border-line px-3.5 py-2.5 text-xs text-muted">
              <span className="kbd">{MOD_KEY} ↵</span> runs the active check. <span className="kbd">Esc</span> closes.
            </p>
          </Popover.Popup>
        </Popover.Positioner>
      </Popover.Portal>
    </Popover.Root>
  );
}
