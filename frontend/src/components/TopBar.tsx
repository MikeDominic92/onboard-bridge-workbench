import { Gauge, Moon, PlayCircle, RotateCcw, Sun, Waypoints } from "lucide-react";
import type { EvalScorecard, Profile, ProfileId, Theme } from "../lib/types";
import { Button } from "./ui";

export function TopBar({
  profiles,
  profileId,
  onProfileChange,
  theme,
  onToggleTheme,
  onReset,
  resetting,
  onOpenTour,
  onOpenEvals,
  evals,
}: {
  profiles: Profile[];
  profileId: ProfileId;
  onProfileChange: (id: ProfileId) => void;
  theme: Theme;
  onToggleTheme: () => void;
  onReset: () => void;
  resetting: boolean;
  onOpenTour: () => void;
  onOpenEvals: () => void;
  evals: EvalScorecard | null;
}) {
  const nextMode = theme === "dark" ? "Day" : "Night";
  return (
    <header className="surface-chrome sticky top-0 z-30" data-testid="topbar">
      <div className="topbar-inner mx-auto w-full max-w-[1440px] px-3 py-2 sm:px-6">
        <div className="topbar-brand flex min-w-0 items-center gap-2.5">
          <span aria-hidden className="grid size-9 shrink-0 place-items-center rounded-m bg-accent text-on-accent">
            <Waypoints className="size-5" strokeWidth={2.25} />
          </span>
          <div className="min-w-0">
            <p className="truncate text-[15px] font-semibold leading-tight tracking-tight text-ink">OnboardBridge</p>
            <p className="hidden truncate text-xs leading-tight text-muted sm:block">Onboarding &amp; Integration Control Plane</p>
          </div>
        </div>

        <div className="topbar-profile flex min-w-0 items-center gap-2">
          <label htmlFor="profile-switcher" className="text-xs font-semibold whitespace-nowrap text-ink-2 max-sm:sr-only">
            Profile
          </label>
          <select
            id="profile-switcher"
            data-testid="profile-switcher"
            className="control min-w-0 sm:max-w-[23rem]"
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

        <div className="topbar-util flex items-center gap-1">
          <Button
            variant="ghost"
            onClick={onToggleTheme}
            icon={theme === "dark" ? <Sun aria-hidden className="size-4" /> : <Moon aria-hidden className="size-4" />}
            data-testid="theme-toggle"
            title={`Switch to ${nextMode} mode`}
            className="px-2.5 sm:px-3"
          >
            <span className="max-sm:sr-only">{nextMode}</span>
            <span className="sr-only"> mode</span>
          </Button>
          <Button
            variant="ghost"
            onClick={onReset}
            busy={resetting}
            disabled={resetting}
            icon={<RotateCcw aria-hidden className="size-4" />}
            data-testid="reset-demo"
            title="Reset Demo Data"
            className="px-2.5 sm:px-3"
          >
            <span className="max-sm:sr-only">Reset Demo</span>
            <span className="sr-only"> Data</span>
          </Button>
        </div>

        <div className="topbar-actions flex items-center gap-1.5">
          <Button
            variant="secondary"
            onClick={onOpenTour}
            icon={<PlayCircle aria-hidden className="size-4" />}
            data-testid="open-tour"
            title="90s Guided Tour"
            className="px-2.5 sm:px-3"
          >
            <span className="max-sm:sr-only">90s Guided Tour</span>
          </Button>
          <Button
            variant="primary"
            onClick={onOpenEvals}
            icon={<Gauge aria-hidden className="size-4" />}
            data-testid="open-evals"
            title="Eval Scorecard"
            className="px-2.5 sm:px-3"
          >
            <span className="max-sm:sr-only">Evals</span>
            <span className="tabular-nums max-sm:sr-only">{evals ? `${evals.passed}/${evals.total}` : "…"}</span>
            <span className="sr-only"> scorecard</span>
          </Button>
        </div>
      </div>
    </header>
  );
}
