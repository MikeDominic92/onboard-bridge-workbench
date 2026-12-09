import { useRef, useState } from "react";
import { Popover } from "@base-ui/react/popover";
import type { ApiMode, Profile, ProfileId, TenantSummary, Theme } from "../lib/types";
import { CLAIMS } from "../lib/claims";
import { SEED } from "../lib/storage";
import { BROWSER_BUILD } from "../lib/api";

export interface LcdProps {
  profiles: Profile[];
  profileId: ProfileId;
  onProfile: (id: ProfileId) => void;
  tenant: TenantSummary;
  sentence: string;
  commitLabel: string;
  onCommit: () => void;
  committing: boolean;
  theme: Theme;
  onTheme: () => void;
  traceOpen: boolean;
  onTrace: () => void;
  mode: ApiMode | null;
  onEvals: () => void;
  onExport: () => void;
  onImport: (file: File) => void;
  onReset: () => void;
  onTour: () => void;
  resetting: boolean;
  evalLive: string;
}

export function LcdStrip(p: LcdProps) {
  const [open, setOpen] = useState(false);
  const fileRef = useRef<HTMLInputElement>(null);
  const close = (fn: () => void) => () => {
    setOpen(false);
    fn();
  };
  return (
    <header className="lcd" data-testid="topbar">
      <span className="brand">
        onboardbridge
      </span>
      <label className="sr-only" htmlFor="profile-switcher">
        Preset
      </label>
      <select
        id="profile-switcher"
        className="select preset preset-select"
        data-testid="profile-switcher"
        value={p.profileId}
        onChange={(e) => p.onProfile(e.target.value as ProfileId)}
      >
        {p.profiles.map((pr) => (
          <option key={pr.id} value={pr.id}>
            {pr.label}
          </option>
        ))}
      </select>
      <div className="readout" data-testid="lcd-readout" aria-live="polite">
        <span className="mono readout__tenant" data-testid="lcd-tenant">
          {p.tenant.domain} · {p.tenant.idp} / {p.tenant.hris}
        </span>
        <span className="readout__sentence" data-testid="lcd-sentence" title={p.sentence}>
          {p.sentence}
        </span>
      </div>
      <div className="commit">
        <button type="button" className="key key--commit" data-testid="primary-commit-key" onClick={p.onCommit} disabled={p.committing}>
          {p.commitLabel}
        </button>
      </div>
      <div className="utility">
        <Popover.Root open={open} onOpenChange={setOpen}>
          <Popover.Trigger className="key" data-testid="lab-controls" title="Lab controls">
            lab
          </Popover.Trigger>
          <Popover.Portal>
            <Popover.Positioner side="bottom" align="end" sideOffset={4} collisionPadding={8} style={{ zIndex: 50 }}>
              <Popover.Popup className="popover" data-testid="lab-controls-popup">
                <div className="popover__body">
                  <Popover.Title className="label">lab controls</Popover.Title>
                  <button type="button" className="key" onClick={close(p.onEvals)} data-testid="lab-evals">
                    eval suite <span className="mono" data-claim="eval_pass">{CLAIMS.display.eval_pass}</span>
                  </button>
                  <button type="button" className="key" onClick={close(p.onExport)} data-testid="lab-export">
                    export state (.json)
                  </button>
                  <button type="button" className="key" onClick={() => fileRef.current?.click()} data-testid="lab-import">
                    import state (.json)
                  </button>
                  <input
                    ref={fileRef}
                    type="file"
                    accept="application/json,.json"
                    hidden
                    data-testid="lab-import-file"
                    onChange={(e) => {
                      const f = e.currentTarget.files?.[0];
                      e.currentTarget.value = "";
                      if (f) {
                        setOpen(false);
                        p.onImport(f);
                      }
                    }}
                  />
                  <button type="button" className="key" onClick={close(p.onReset)} disabled={p.resetting} data-testid="lab-reset">
                    reset demo · seed {SEED}
                  </button>
                  <button type="button" className="key" onClick={close(p.onTour)} data-testid="lab-tour">
                    guided tour
                  </button>
                  <Popover.Description className="mono muted" data-testid="lab-engine">
                    engine {p.mode ?? "probing"} · {BROWSER_BUILD ? "static browser build" : "api probe build"} · seed {SEED} · in-browser evals {p.evalLive}
                  </Popover.Description>
                </div>
              </Popover.Popup>
            </Popover.Positioner>
          </Popover.Portal>
        </Popover.Root>
        <button type="button" className="key" aria-pressed={p.traceOpen} onClick={p.onTrace} data-testid="trace-drawer-toggle" title="Toggle the trace drawer (~ key)">
          ~ trace
        </button>
        <button
          type="button"
          className="key"
          onClick={p.onTheme}
          data-testid="theme-toggle"
          data-theme-state={p.theme}
          aria-label={p.theme === "dark" ? "night theme on, switch to day" : "day theme on, switch to night"}
          title={p.theme === "dark" ? "Night mode on · switch to day" : "Day mode on · switch to night"}
        >
          {p.theme === "dark" ? "night" : "day"}
        </button>
      </div>
    </header>
  );
}
