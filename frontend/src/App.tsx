import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Tabs } from "@base-ui/react/tabs";
import { api } from "./lib/api";
import { applyTheme, readUrlState, writeUrlState } from "./lib/urlState";
import type {
  AlertKind,
  ApiMode,
  EvalScorecard,
  EventsResponse,
  EvidenceContext,
  Profile,
  ProfileId,
  ReceiptVerifyResult,
  Theme,
  ViewId,
} from "./lib/types";
import { WorkbenchContext, type Preload, type ToastTone, type Workbench } from "./state";
import { TopBar, type HeaderTab } from "./components/TopBar";
import { runActiveDiagnostic } from "./lib/hotkeys";
import { TourDialog } from "./components/TourDialog";
import { EvalDialog } from "./components/EvalDialog";
import { GlanceStrip } from "./components/GlanceStrip";
import { Toast, type ToastMessage } from "./components/Toast";
import { QueueView } from "./views/QueueView";
import { InspectorView } from "./views/InspectorView";
import { WebhookView } from "./views/WebhookView";
import { CommsView } from "./views/CommsView";
import { ArchitectureView } from "./views/ArchitectureView";

const TABS: HeaderTab[] = [
  { id: "queue", label: "Customer Health", short: "Health" },
  { id: "inspector", label: "Login & Staff Sync", short: "Login" },
  { id: "webhooks", label: "Alert Delivery", short: "Alerts" },
  { id: "comms", label: "Customer Updates", short: "Updates" },
  { id: "architecture", label: "How It Works", short: "How" },
];

export function App() {
  const initial = useMemo(readUrlState, []);
  const [profileId, setProfileId] = useState<ProfileId>(initial.profile);
  const [theme, setTheme] = useState<Theme>(initial.theme);
  const [view, setView] = useState<ViewId>(initial.view);
  const [mode, setMode] = useState<ApiMode | null>(null);
  const [profiles, setProfiles] = useState<Profile[] | null>(null);
  const [events, setEvents] = useState<EventsResponse | null>(null);
  const [evals, setEvals] = useState<EvalScorecard | null>(null);
  const [receipts, setReceipts] = useState<ReceiptVerifyResult | null>(null);
  const [evidence, setEvidence] = useState<EvidenceContext | null>(null);
  const [preload, setPreload] = useState<Preload | null>(null);
  const [resetNonce, setResetNonce] = useState(0);
  const [resetting, setResetting] = useState(false);
  const [tourOpen, setTourOpen] = useState(false);
  const [evalOpen, setEvalOpen] = useState(false);
  const [toast, setToast] = useState<ToastMessage | null>(null);
  const [bootError, setBootError] = useState<string | null>(null);
  const toastId = useRef(0);
  const profileRef = useRef(profileId);
  profileRef.current = profileId;

  useEffect(() => applyTheme(theme), [theme]);
  useEffect(() => writeUrlState({ profile: profileId, theme, view }), [profileId, theme, view]);

  useEffect(() => {
    const onHash = () => {
      const next = readUrlState();
      setView(next.view);
    };
    const onPop = () => {
      const next = readUrlState();
      setView(next.view);
      setProfileId(next.profile);
      setTheme(next.theme);
    };
    window.addEventListener("hashchange", onHash);
    window.addEventListener("popstate", onPop);
    return () => {
      window.removeEventListener("hashchange", onHash);
      window.removeEventListener("popstate", onPop);
    };
  }, []);

  // Cmd/Ctrl+Enter runs the active view's diagnostic (Escape is handled by each Base UI popup).
  const viewRef = useRef(view);
  viewRef.current = view;
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== "Enter" || !(e.metaKey || e.ctrlKey) || e.altKey || e.repeat) return;
      if (runActiveDiagnostic(viewRef.current)) e.preventDefault();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  useEffect(() => {
    let alive = true;
    const fail = (what: string) => (e: unknown) => {
      console.warn(`OnboardBridge: ${what} failed`, e);
      if (alive && what === "profiles") setBootError(e instanceof Error ? e.message : String(e));
    };
    void api.mode().then((m) => alive && setMode(m));
    api.profiles().then((p) => alive && setProfiles(p), fail("profiles"));
    api.evalsLatest().then((e) => alive && setEvals(e), fail("evals"));
    api.receiptsVerify().then((r) => alive && setReceipts(r), fail("receipts"));
    return () => {
      alive = false;
    };
  }, []);

  const refreshEvents = useCallback(async () => {
    const requested = profileRef.current;
    const res = await api.events(requested);
    if (profileRef.current === requested) setEvents(res);
  }, []);

  useEffect(() => {
    refreshEvents().catch((e: unknown) => console.warn("OnboardBridge: events failed", e));
  }, [profileId, resetNonce, refreshEvents]);

  const profile = useMemo(() => profiles?.find((p) => p.id === profileId) ?? profiles?.[0] ?? null, [profiles, profileId]);

  useEffect(() => {
    if (profile) setEvidence(profile.default_evidence);
  }, [profile, resetNonce]);

  const notify = useCallback((message: string, tone: ToastTone = "info") => {
    toastId.current += 1;
    setToast({ id: toastId.current, message, tone });
  }, []);

  const refreshLedger = useCallback(async () => {
    const res = await api.receiptsVerify();
    setReceipts(res);
    return res;
  }, []);

  const navigate = useCallback((v: ViewId) => {
    setView(v);
    window.scrollTo({ top: 0 });
  }, []);

  const inspectTrace = useCallback(
    (kind: AlertKind, sampleId: string) => {
      setPreload((prev) => ({ kind, sampleId, nonce: (prev?.nonce ?? 0) + 1 }));
      navigate(kind === "webhook" ? "webhooks" : "inspector");
    },
    [navigate],
  );

  const sendEvidence = useCallback(
    (ctx: EvidenceContext) => {
      setEvidence(ctx);
      navigate("comms");
      notify(`Evidence ${ctx.evidence_ids.join(", ")} attached to the Comms Desk.`, "pass");
    },
    [navigate, notify],
  );

  const switchProfile = useCallback(
    (id: ProfileId) => {
      setProfileId(id);
      const label = profiles?.find((p) => p.id === id)?.short_label ?? id;
      notify(`Switched to the ${label} preset.`, "info");
    },
    [profiles, notify],
  );

  const resetDemo = useCallback(async () => {
    setResetting(true);
    try {
      const res = await api.reset(profileId);
      setPreload(null);
      setResetNonce((n) => n + 1);
      await refreshLedger();
      notify(`Workspace reset. Ledger re-seeded with ${res.receipts} genesis-chained receipts.`, "pass");
    } catch {
      notify("Reset failed. The workspace kept its current data.", "block");
    } finally {
      setResetting(false);
    }
  }, [profileId, refreshLedger, notify]);

  const tenant = profile ? (events?.profile === profile.id ? events.tenant : profile.tenant) : null;

  const workbench: Workbench | null =
    profile && profiles && tenant && evidence
      ? {
          mode,
          profiles,
          profile,
          tenant: { ...tenant, receipt_count: receipts ? receipts.receipts.filter((r) => r.profile === profile.id).length : tenant.receipt_count },
          events: events?.profile === profile.id ? events : null,
          evals,
          evidence,
          receipts,
          preload,
          navigate,
          inspectTrace,
          sendEvidence,
          notify,
          refreshLedger,
          refreshEvents,
          openEvals: () => setEvalOpen(true),
        }
      : null;

  if (!workbench) {
    return (
      <div className="grid min-h-dvh place-items-center bg-canvas p-6 text-ink" role="status" aria-live="polite">
        {bootError ? (
          <p className="max-w-prose text-sm text-block" role="alert">
            Could not load the live workspace: {bootError}
          </p>
        ) : (
          <p className="text-sm text-ink-2">Loading synthetic onboarding workspace…</p>
        )}
      </div>
    );
  }

  const viewKey = `${profileId}-${resetNonce}`;

  return (
    <WorkbenchContext.Provider value={workbench}>
      <a
        href="#workspace"
        className="sr-only-focusable btn btn-primary fixed left-3 top-3 z-50"
        onClick={() => document.getElementById("workspace")?.focus()}
      >
        Skip to workspace
      </a>
      <Tabs.Root value={view} onValueChange={(v) => navigate(v as ViewId)} className="min-h-dvh bg-canvas text-ink">
        <TopBar
          tabs={TABS}
          profiles={profiles ?? []}
          profileId={profileId}
          onProfileChange={switchProfile}
          theme={theme}
          onToggleTheme={() => setTheme((t) => (t === "dark" ? "light" : "dark"))}
          mode={mode}
          evals={evals}
          receipts={receipts}
          onReset={resetDemo}
          resetting={resetting}
          onOpenTour={() => setTourOpen(true)}
          onOpenEvals={() => setEvalOpen(true)}
        />
        <main id="workspace" tabIndex={-1} className="mx-auto grid w-full max-w-[1440px] grid-cols-[minmax(0,1fr)] gap-4 px-3 pt-4 pb-10 sm:px-6">
          {view === "architecture" ? null : <GlanceStrip />}
          <Tabs.Panel value="queue" keepMounted className="[[hidden]]:hidden">
            <QueueView key={viewKey} />
          </Tabs.Panel>
          <Tabs.Panel value="inspector" keepMounted className="[[hidden]]:hidden">
            <InspectorView key={viewKey} />
          </Tabs.Panel>
          <Tabs.Panel value="webhooks" keepMounted className="[[hidden]]:hidden">
            <WebhookView key={viewKey} />
          </Tabs.Panel>
          <Tabs.Panel value="comms" keepMounted className="[[hidden]]:hidden">
            <CommsView key={viewKey} />
          </Tabs.Panel>
          <Tabs.Panel value="architecture" keepMounted className="[[hidden]]:hidden">
            <ArchitectureView key={viewKey} theme={theme} />
          </Tabs.Panel>
        </main>
      </Tabs.Root>
      <TourDialog
        open={tourOpen}
        onOpenChange={setTourOpen}
        onJump={(target) => {
          setTourOpen(false);
          if (target.profile && target.profile !== profileId) setProfileId(target.profile);
          if (target.preload) inspectTrace(target.preload.kind, target.preload.sampleId);
          navigate(target.view);
          if (target.openEvals) setTimeout(() => setEvalOpen(true), 260);
        }}
      />
      <EvalDialog open={evalOpen} onOpenChange={setEvalOpen} evals={evals} />
      <Toast toast={toast} onDismiss={() => setToast(null)} />
    </WorkbenchContext.Provider>
  );
}
