import { useCallback, useEffect, useMemo, useRef, useState, type CSSProperties } from "react";
import { api } from "./lib/api";
import { mockEngine } from "./lib/mockEngine";
import { applyTheme, readUrlState, writeUrlState } from "./lib/urlState";
import {
  BENCH_MODES,
  broadcast,
  buildExport,
  clearState,
  defaultState,
  loadState,
  onBroadcast,
  parseImport,
  saveState,
  SEED,
  type BenchMode,
  type PersistedState,
  type ProfileInputs,
} from "./lib/storage";
import { PRESET_FACE, modeForKind } from "./lib/presets";
import { runActiveDiagnostic } from "./lib/hotkeys";
import { clearTrace, trace } from "./lib/trace";
import { downloadText } from "./lib/download";
import type { AlertEvent, ApiMode, EvalScorecard, EventsResponse, EvidenceContext, Profile, ProfileId, ReceiptVerifyResult, Theme } from "./lib/types";
import { LAMP_IDS, WorkbenchContext, type LampId, type LampState, type LoadRequest, type ToastTone, type Workbench } from "./state";
import { LcdStrip } from "./components/LcdStrip";
import { Divider, EvalDialog, LampRow, LeftBench, ModeToggle, TourDialog, TraceDrawer, Toast, type ChannelFilter, type ToastMessage } from "./components/Faceplate";
import { SamlWell } from "./wells/SamlWell";
import { ScimWell } from "./wells/ScimWell";
import { WebhookWell } from "./wells/WebhookWell";
import { HrisWell } from "./wells/HrisWell";
import { CommsWell } from "./wells/CommsWell";
import { ArchWell } from "./wells/ArchWell";

export const HONEST_FOOTER =
  "Runs locally in your browser · synthetic seed 20261207 · state persists in this browser profile until reset or evicted · full FastAPI + PostgreSQL 16 stack in repo.";

type LampSources = Record<LampId, Record<string, { state: LampState; note: string }>>;
const emptyLamps = (): LampSources => ({ IDP: {}, ACS: {}, CLK: {}, DIR: {}, HOOK: {}, TEST: {} });
const RANK: Record<LampState, number> = { sync: 5, fault: 4, wait: 3, live: 2, off: 1 };

function initialState(): { ps: PersistedState; theme: Theme } {
  const url = readUrlState();
  const stored = loadState() ?? defaultState();
  const ps: PersistedState = { ...stored, profile: url.profileExplicit ? url.profile : stored.profile };
  if (url.mode && (BENCH_MODES as readonly string[]).includes(url.mode)) ps.mode = url.mode as BenchMode;
  return { ps, theme: url.themeExplicit ? url.theme : (stored.theme ?? "light") };
}

const isEditable = (t: EventTarget | null) =>
  t instanceof HTMLElement && (t.isContentEditable || ["INPUT", "TEXTAREA", "SELECT"].includes(t.tagName));

export function App() {
  const init = useMemo(initialState, []);
  const [ps, setPs] = useState<PersistedState>(init.ps);
  const [theme, setTheme] = useState<Theme>(init.theme);
  const [apiMode, setApiMode] = useState<ApiMode | null>(null);
  const [profiles, setProfiles] = useState<Profile[] | null>(null);
  const [events, setEvents] = useState<EventsResponse | null>(null);
  const [evals, setEvals] = useState<EvalScorecard | null>(null);
  const [receipts, setReceipts] = useState<ReceiptVerifyResult | null>(null);
  const [evidence, setEvidence] = useState<EvidenceContext | null>(null);
  const [load, setLoad] = useState<LoadRequest | null>(null);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [filter, setFilter] = useState<ChannelFilter>("all");
  const [lampSources, setLampSources] = useState<LampSources>(emptyLamps);
  const [nonce, setNonce] = useState(0);
  const [resetting, setResetting] = useState(false);
  const [evalOpen, setEvalOpen] = useState(false);
  const [tourOpen, setTourOpen] = useState(false);
  const [toast, setToast] = useState<ToastMessage | null>(null);
  const [bootError, setBootError] = useState<string | null>(null);
  const [degraded, setDegraded] = useState(false);
  const toastId = useRef(0);
  const profileRef = useRef(ps.profile);
  profileRef.current = ps.profile;

  const notify = useCallback((message: string, tone: ToastTone = "info") => {
    toastId.current += 1;
    setToast({ id: toastId.current, message, tone });
  }, []);

  /* ---------- persistence: every state change is written through, validated on the next load */
  useEffect(() => {
    const outcome = saveState({ ...ps, theme });
    if (outcome === "degraded" && !degraded) {
      setDegraded(true);
      notify("Browser storage is full or blocked; this session keeps working in memory only.", "warn");
    }
  }, [ps, theme, degraded, notify]);

  useEffect(() => applyTheme(theme), [theme]);
  useEffect(() => writeUrlState({ profile: ps.profile, theme, mode: ps.mode }), [ps.profile, theme, ps.mode]);

  /* ---------- boot */
  useEffect(() => {
    let alive = true;
    trace("boot", `boot seed=${SEED} storage=${loadState() ? "restored v1 state" : "seeded default"}`);
    void api.mode().then((m) => {
      if (!alive) return;
      setApiMode(m);
      trace("boot", `engine ${m}${import.meta.env.VITE_APP_MODE === "browser" ? " (static browser build, no network probe)" : ""}`);
    });
    api.profiles().then(
      (p) => alive && setProfiles(p),
      (e: unknown) => alive && setBootError(e instanceof Error ? e.message : String(e)),
    );
    api.evalsLatest().then(
      (e) => {
        if (!alive) return;
        setEvals(e);
        trace("boot", `in-browser golden suite ${e.passed}/${e.total} gate=${e.gate_passed ? "passed" : "failed"}`);
      },
      () => undefined,
    );
    api.receiptsVerify().then((r) => alive && setReceipts(r), () => undefined);
    const off = onBroadcast(() => window.location.reload());
    return () => {
      alive = false;
      off();
    };
  }, []);

  const refreshEvents = useCallback(async () => {
    const requested = profileRef.current;
    const res = await api.events(requested);
    if (profileRef.current === requested) setEvents(res);
  }, []);

  useEffect(() => {
    refreshEvents().catch(() => undefined);
  }, [ps.profile, nonce, refreshEvents]);

  const refreshLedger = useCallback(async () => {
    const res = await api.receiptsVerify();
    setReceipts(res);
    return res;
  }, []);

  const profile = useMemo(() => profiles?.find((p) => p.id === ps.profile) ?? profiles?.[0] ?? null, [profiles, ps.profile]);

  useEffect(() => {
    if (profile) setEvidence(profile.default_evidence);
  }, [profile, nonce]);

  /* ---------- lamps */
  const report = useCallback((lamp: LampId, state: LampState, note: string, source = "main") => {
    setLampSources((prev) => {
      const cur = prev[lamp][source];
      if (cur && cur.state === state && cur.note === note) return prev;
      return { ...prev, [lamp]: { ...prev[lamp], [source]: { state, note } } };
    });
  }, []);

  useEffect(() => {
    if (!evals) report("TEST", "sync", "golden suite", "evals");
    else report("TEST", evals.gate_passed ? "live" : "fault", `${evals.passed}/${evals.total}`, "evals");
  }, [evals, report]);

  const lamps = useMemo(() => {
    const out = {} as Record<LampId, { state: LampState; note: string }>;
    for (const id of LAMP_IDS) {
      const all = Object.values(lampSources[id]);
      const top = all.reduce<{ state: LampState; note: string } | null>((a, b) => (!a || RANK[b.state] > RANK[a.state] ? b : a), null);
      out[id] = top ?? { state: "off", note: "idle" };
    }
    return out;
  }, [lampSources]);

  /* ---------- state helpers */
  const update = useCallback((patch: Partial<PersistedState>) => setPs((prev) => ({ ...prev, ...patch })), []);

  const setInput = useCallback(<K extends keyof ProfileInputs>(key: K, value: ProfileInputs[K]) => {
    setPs((prev) => ({ ...prev, inputs: { ...prev.inputs, [prev.profile]: { ...prev.inputs[prev.profile], [key]: value } } }));
  }, []);

  const setBenchMode = useCallback((m: BenchMode) => update({ mode: m }), [update]);

  const sendEvidence = useCallback(
    (ctx: EvidenceContext) => {
      setEvidence(ctx);
      update({ mode: "comms" });
    },
    [update],
  );

  const select = useCallback(
    (e: AlertEvent) => {
      setSelectedId(e.id);
      update({ mode: modeForKind(e.kind) });
      setLoad((prev) => ({ kind: e.kind, sampleId: e.sample_id, nonce: (prev?.nonce ?? 0) + 1 }));
      trace("boot", `queue select ${e.id} → ${e.kind} ${e.sample_id}`);
    },
    [update],
  );

  const commit = useCallback(() => {
    if (!profile) return;
    const c = PRESET_FACE[profile.id].commit;
    const ev = events?.events.find((e) => e.sample_id === c.sampleId || e.fault_code === c.fault);
    if (ev) select(ev);
    else {
      update({ mode: c.mode });
      setLoad((prev) => ({ kind: c.kind, sampleId: c.sampleId, nonce: (prev?.nonce ?? 0) + 1 }));
    }
    if (window.matchMedia("(max-width: 1023px)").matches) {
      requestAnimationFrame(() => document.getElementById("bench-right")?.scrollIntoView({ block: "start" }));
    }
  }, [profile, events, select, update]);

  const switchProfile = useCallback(
    (id: ProfileId) => {
      const started = performance.now();
      setSelectedId(null);
      setLoad(null);
      setLampSources((prev) => ({ ...emptyLamps(), TEST: prev.TEST }));
      update({ profile: id });
      trace("boot", `preset → ${id}`);
      requestAnimationFrame(() => trace("boot", `preset switch painted in ${Math.round(performance.now() - started)}ms`));
    },
    [update],
  );

  const toggleResolved = useCallback(
    (id: string) => {
      setPs((prev) => ({ ...prev, resolved: prev.resolved.includes(id) ? prev.resolved.filter((x) => x !== id) : [...prev.resolved, id] }));
      trace("store", `localStorage resolved toggle ${id}`, id);
    },
    [],
  );

  const resetDemo = useCallback(async () => {
    setResetting(true);
    try {
      clearState();
      clearTrace();
      const res = await api.reset(ps.profile);
      const fresh: PersistedState = { ...defaultState(ps.profile) };
      setPs(fresh);
      setSelectedId(null);
      setLoad(null);
      setFilter("all");
      setLampSources((prev) => ({ ...emptyLamps(), TEST: prev.TEST }));
      setNonce((n) => n + 1);
      await refreshLedger();
      broadcast({ type: "reset" });
      trace("store", `reset demo seed=${SEED} receipts=${res.receipts}`, String(SEED));
      notify(`Demo reset to seed ${SEED}. Ledger re-seeded with ${res.receipts} genesis-chained receipts.`, "pass");
    } catch {
      notify("Reset failed. The workspace kept its current data.", "block");
    } finally {
      setResetting(false);
    }
  }, [ps.profile, refreshLedger, notify]);

  const exportState = useCallback(async () => {
    const bundle = await buildExport({ ...ps, theme }, receipts?.receipts ?? []);
    const text = JSON.stringify(bundle, null, 2) + "\n";
    downloadText(`onboardbridge-state-${SEED}.json`, text, "application/json");
    trace("store", `export state receipts=${bundle.receipts.length} drafts=${bundle.drafts.length}`, text);
  }, [ps, theme, receipts]);

  const importState = useCallback(
    async (file: File) => {
      try {
        const bundle = parseImport(await file.text());
        await mockEngine.importVault(bundle.receipts, bundle.drafts);
        setPs(bundle.state);
        saveState(bundle.state);
        if (bundle.state.theme) setTheme(bundle.state.theme);
        setSelectedId(null);
        setLoad(null);
        setNonce((n) => n + 1);
        const chain = await refreshLedger();
        broadcast({ type: "import" });
        trace("store", `import state receipts=${bundle.receipts.length} chain=${chain?.valid ? "valid" : "broken"}`);
        notify(`State imported: ${bundle.receipts.length} receipts, chain ${chain?.valid ? "valid" : "broken"}.`, chain?.valid ? "pass" : "block");
      } catch (e) {
        notify(e instanceof Error ? e.message : "Import failed.", "block");
      }
    },
    [refreshLedger, notify],
  );

  /* ---------- keyboard: ~ toggles the trace drawer, Cmd/Ctrl+Enter runs the active instrument */
  const modeRef = useRef(ps.mode);
  modeRef.current = ps.mode;
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Enter" && (e.metaKey || e.ctrlKey) && !e.altKey && !e.repeat) {
        if (runActiveDiagnostic(modeRef.current)) e.preventDefault();
        return;
      }
      if ((e.key === "~" || e.key === "`") && !isEditable(e.target) && !e.metaKey && !e.ctrlKey) {
        e.preventDefault();
        setPs((prev) => ({ ...prev, traceOpen: !prev.traceOpen }));
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  if (!profile || !profiles || !evidence) {
    return (
      <div className="chassis" style={{ placeItems: "center", display: "grid" }} role="status" aria-live="polite">
        {bootError ? (
          <p className="alert" role="alert">
            Could not load the workspace: {bootError}
          </p>
        ) : (
          <p className="label">loading instrument</p>
        )}
      </div>
    );
  }

  const tenantBase = events?.profile === profile.id ? events.tenant : profile.tenant;
  const tenant = { ...tenantBase, receipt_count: receipts ? receipts.receipts.filter((r) => r.profile === profile.id).length : tenantBase.receipt_count };
  const face = PRESET_FACE[profile.id];
  const evList = events?.profile === profile.id ? events.events : [];

  const wb: Workbench = {
    mode: apiMode,
    profiles,
    profile,
    tenant,
    events: events?.profile === profile.id ? events : null,
    evals,
    receipts,
    evidence,
    inputs: ps.inputs[profile.id] ?? {},
    setInput,
    load,
    benchMode: ps.mode,
    setBenchMode,
    report,
    sendEvidence,
    notify,
    refreshLedger,
    refreshEvents,
    notes: ps.notes,
    setNotes: (n: string) => update({ notes: n }),
  };

  const benchKey = `${profile.id}-${nonce}`;
  const m = ps.mode;

  return (
    <WorkbenchContext.Provider value={wb}>
      <a href="#bench-right" className="skip">
        Skip to instrument bench
      </a>
      <div className="chassis">
        <LcdStrip
          profiles={profiles}
          profileId={profile.id}
          onProfile={switchProfile}
          tenant={tenant}
          sentence={face.sentence}
          commitLabel={face.commit.label}
          onCommit={commit}
          committing={false}
          theme={theme}
          onTheme={() => setTheme((t) => (t === "dark" ? "light" : "dark"))}
          traceOpen={ps.traceOpen}
          onTrace={() => update({ traceOpen: !ps.traceOpen })}
          mode={apiMode}
          onEvals={() => setEvalOpen(true)}
          onExport={() => void exportState()}
          onImport={(f) => void importState(f)}
          onReset={() => void resetDemo()}
          onTour={() => setTourOpen(true)}
          resetting={resetting}
          evalLive={evals ? `${evals.passed}/${evals.total}` : "running"}
        />
        <LampRow lamps={lamps} />
        <main className="bench" style={{ "--split": `${ps.split}%` } as CSSProperties} data-testid="bench" data-seed={SEED}>
          <h1 className="sr-only">OnboardBridge instrument bench · {profile.label}</h1>
          <LeftBench
            tenant={tenant}
            events={evList}
            receiptCount={tenant.receipt_count}
            resolved={ps.resolved}
            selectedId={selectedId}
            filter={filter}
            onFilter={setFilter}
            onSelect={select}
            onToggleResolved={toggleResolved}
            vault={{
              verified: receipts ? receipts.verified : null,
              total: receipts ? receipts.total : null,
              degraded,
              resetting,
              onExport: () => void exportState(),
              onImport: (f) => void importState(f),
              onReset: () => void resetDemo(),
            }}
          />
          <Divider split={ps.split} onSplit={(n) => update({ split: n })} />
          <section className="panel" id="bench-right" tabIndex={-1} aria-label="Instrument bench" data-testid="right-bench" data-mode={m}>
            <div className="mode-bar">
              <ModeToggle mode={m} onMode={setBenchMode} />
              <span className="label">{profile.archetype.toLowerCase()} · {tenant.stage.toLowerCase()}</span>
            </div>
            <div key={benchKey}>
              <div hidden={m !== "saml"}>
                <SamlWell active={m === "saml"} />
              </div>
              <div hidden={m !== "scim"}>
                <ScimWell active={m === "scim"} />
              </div>
              <div hidden={m !== "webhook"}>
                <WebhookWell active={m === "webhook"} />
              </div>
              <div hidden={m !== "hris"}>
                <HrisWell />
              </div>
              <div hidden={m !== "comms"}>
                <CommsWell active={m === "comms"} />
              </div>
              <div hidden={m !== "arch"}>
                <ArchWell />
              </div>
            </div>
          </section>
        </main>
        <TraceDrawer open={ps.traceOpen} onClose={() => update({ traceOpen: false })} />
        <footer className="footer" data-testid="honest-footer">
          <p data-testid="honest-mode">{HONEST_FOOTER}</p>
          <p className="mono">
            engine {apiMode ?? "probing"} · seed {SEED}
            {degraded ? " · storage degraded to memory" : ""}
          </p>
        </footer>
      </div>
      <EvalDialog open={evalOpen} onOpenChange={setEvalOpen} evals={evals} />
      <TourDialog open={tourOpen} onOpenChange={setTourOpen} />
      <Toast toast={toast} onDismiss={() => setToast(null)} />
    </WorkbenchContext.Provider>
  );
}
