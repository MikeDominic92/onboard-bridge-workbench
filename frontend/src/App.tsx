import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Tabs } from "@base-ui/react/tabs";
import { Inbox, Mail, Network, ScanSearch, Webhook } from "lucide-react";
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
import { TopBar } from "./components/TopBar";
import { TourDialog } from "./components/TourDialog";
import { EvalDialog } from "./components/EvalDialog";
import { Toast, type ToastMessage } from "./components/Toast";
import { ModeBadge } from "./components/ModeBadge";
import { QueueView } from "./views/QueueView";
import { InspectorView } from "./views/InspectorView";
import { WebhookView } from "./views/WebhookView";
import { CommsView } from "./views/CommsView";
import { ArchitectureView } from "./views/ArchitectureView";

const TABS: Array<{ id: ViewId; label: string; short: string; Icon: typeof Inbox }> = [
  { id: "queue", label: "Health Queue", short: "Queue", Icon: Inbox },
  { id: "inspector", label: "SAML & SCIM Inspector", short: "Inspector", Icon: ScanSearch },
  { id: "webhooks", label: "Webhook Replay", short: "Webhooks", Icon: Webhook },
  { id: "comms", label: "Comms & Approval", short: "Comms", Icon: Mail },
  { id: "architecture", label: "Architecture & Proof", short: "Architecture", Icon: Network },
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
      notify(`Demo data reset. Ledger re-seeded with ${res.receipts} genesis-chained receipts.`, "pass");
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
      <div className="min-h-dvh bg-canvas text-ink">
        <TopBar
          profiles={profiles ?? []}
          profileId={profileId}
          onProfileChange={switchProfile}
          theme={theme}
          onToggleTheme={() => setTheme((t) => (t === "dark" ? "light" : "dark"))}
          onReset={resetDemo}
          resetting={resetting}
          onOpenTour={() => setTourOpen(true)}
          onOpenEvals={() => setEvalOpen(true)}
          evals={evals}
        />
        <main id="workspace" tabIndex={-1} className="mx-auto w-full max-w-[1440px] px-3 pb-10 sm:px-6">
          <Tabs.Root value={view} onValueChange={(v) => navigate(v as ViewId)}>
            <div className="flex min-w-0 flex-wrap items-end justify-between gap-x-4 gap-y-1 border-b border-line pt-2">
              <Tabs.List aria-label="Workspace views" className="relative flex min-w-0 max-w-full overflow-x-auto">
                {TABS.map(({ id, label, short, Icon }) => (
                  <Tabs.Tab key={id} value={id} className="tab" data-testid={`tab-${id}`}>
                    <Icon aria-hidden className="size-4" />
                    <span className="xl:hidden">{short}</span>
                    <span className="hidden xl:inline">{label}</span>
                  </Tabs.Tab>
                ))}
                <Tabs.Indicator className="tab-indicator" />
              </Tabs.List>
              <ModeBadge mode={mode} />
            </div>
            <Tabs.Panel value="queue" keepMounted className="pt-4 [[hidden]]:hidden">
              <QueueView key={viewKey} />
            </Tabs.Panel>
            <Tabs.Panel value="inspector" keepMounted className="pt-4 [[hidden]]:hidden">
              <InspectorView key={viewKey} />
            </Tabs.Panel>
            <Tabs.Panel value="webhooks" keepMounted className="pt-4 [[hidden]]:hidden">
              <WebhookView key={viewKey} />
            </Tabs.Panel>
            <Tabs.Panel value="comms" keepMounted className="pt-4 [[hidden]]:hidden">
              <CommsView key={viewKey} />
            </Tabs.Panel>
            <Tabs.Panel value="architecture" keepMounted className="pt-3 [[hidden]]:hidden">
              <ArchitectureView key={viewKey} theme={theme} />
            </Tabs.Panel>
          </Tabs.Root>
        </main>
      </div>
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
