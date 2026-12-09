import { useCallback, useEffect, useState, type ReactNode } from "react";
import { ClipboardPaste, FileCode2, GitCompareArrows, KeyRound, ListChecks, Send, ShieldCheck, Users } from "lucide-react";
import { useWorkbench } from "../state";
import { errorMessage, usePreloadedSample, type ErrorInfo } from "../hooks";
import { api } from "../lib/api";
import { useRunShortcut } from "../lib/hotkeys";
import { DEMO_NOW } from "../lib/saml";
import {
  SAML_SNIPPETS,
  SCIM_SNIPPETS,
  diagnoseScimJson,
  inspectPastedSaml,
  type SamlPasteResult,
  type ScimPasteResult,
} from "../lib/paste";
import { auditReceipt, customerUpdate, samlCurl, samlPythonRepro, scimCurl, scimPythonRepro } from "../lib/fieldOutputs";
import {
  ApiPolicyError,
  type SamlCheck,
  type SamlInspectResult,
  type SamlSample,
  type ScimReconcileRequest,
  type ScimReconcileResult,
  type ScimSample,
  type Status,
} from "../lib/types";
import { Button, EmptyState, ErrorNote, Field, Panel, PlainHeadline, RunHint, Segmented, StatusBadge, cx } from "../components/ui";
import { FieldOutputs } from "../components/FieldOutputs";

type Mode = "saml" | "scim";
type Source = "preset" | "paste";

const scimBaseFor = (domain: string) => `https://scim.onboardbridge.invalid/v2/${domain.split(".")[0] ?? "tenant"}`;

export function InspectorView() {
  const { preload } = useWorkbench();
  const [mode, setMode] = useState<Mode>(preload?.kind === "scim" ? "scim" : "saml");
  const [source, setSource] = useState<Source>("preset");
  useEffect(() => {
    if (preload && preload.kind !== "webhook") {
      setMode(preload.kind);
      setSource("preset");
    }
  }, [preload]);

  return (
    <div className="grid gap-4">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div className="min-w-0">
          <h1 className="text-lg font-semibold text-ink">
            Login &amp; Staff Sync <span className="mono text-xs font-medium text-muted">SAML · SCIM</span>
          </h1>
          <p className="text-xs text-muted">Find why staff cannot sign in or are missing from the roster. Pasted data never leaves the browser.</p>
        </div>
        <div className="flex min-w-0 flex-wrap gap-2 max-sm:w-full">
          <Segmented<Mode>
            label="Protocol"
            className="max-sm:grid max-sm:w-full max-sm:grid-cols-2"
            value={mode}
            onChange={setMode}
            options={[
              { value: "saml", label: "Sign In Check (SAML)", icon: <KeyRound aria-hidden className="size-4" />, testId: "mode-saml" },
              { value: "scim", label: "Staff Sync Check (SCIM)", icon: <Users aria-hidden className="size-4" />, testId: "mode-scim" },
            ]}
          />
          <Segmented<Source>
            label="Payload source"
            className="max-sm:grid max-sm:w-full max-sm:grid-cols-2"
            value={source}
            onChange={setSource}
            options={[
              { value: "preset", label: "Preset Traces", icon: <ListChecks aria-hidden className="size-4" />, testId: "source-preset" },
              {
                value: "paste",
                label: mode === "saml" ? "Paste Custom SAML XML" : "Paste Custom SCIM JSON",
                icon: <ClipboardPaste aria-hidden className="size-4" />,
                testId: "source-paste",
              },
            ]}
          />
        </div>
      </div>
      <div hidden={!(mode === "saml" && source === "preset")}>
        <SamlPanel active={mode === "saml" && source === "preset"} />
      </div>
      <div hidden={!(mode === "scim" && source === "preset")}>
        <ScimPanel active={mode === "scim" && source === "preset"} />
      </div>
      <div hidden={!(mode === "saml" && source === "paste")}>
        <SamlPastePanel active={mode === "saml" && source === "paste"} />
      </div>
      <div hidden={!(mode === "scim" && source === "paste")}>
        <ScimPastePanel active={mode === "scim" && source === "paste"} />
      </div>
    </div>
  );
}

/* ---------------------------------------------------------------- shared result pieces */

function SamlChecks({ checks }: { checks: SamlCheck[] }) {
  return (
    <ul className="inset divide-y divide-line overflow-hidden p-0">
      {checks.map((c) => (
        <li key={c.id} className="grid gap-1 px-3 py-2.5" data-testid={`check-${c.id}`} data-status={c.status}>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <p className="text-[0.8125rem] font-semibold text-ink">{c.label}</p>
            <StatusBadge status={c.status} />
          </div>
          <p className="text-xs text-ink-2">{c.detail}</p>
          <dl className="grid gap-x-4 gap-y-0.5 text-xs sm:grid-cols-2">
            <div className="min-w-0">
              <dt className="inline text-muted">Expected </dt>
              <dd className="mono inline [overflow-wrap:anywhere] text-ink-2">{c.expected}</dd>
            </div>
            <div className="min-w-0">
              <dt className="inline text-muted">Observed </dt>
              <dd className="mono inline [overflow-wrap:anywhere] text-ink">{c.observed}</dd>
            </div>
          </dl>
        </li>
      ))}
    </ul>
  );
}

function MetaList({ entries, testId, single = false }: { entries: Array<[string, string]>; testId?: string; single?: boolean }) {
  return (
    <dl className={cx("inset grid gap-x-6 gap-y-1.5 p-3", !single && "sm:grid-cols-2")} data-testid={testId}>
      {entries.map(([k, v]) => (
        <div key={k} className="grid min-w-0 grid-cols-[8.5rem_minmax(0,1fr)] gap-2 text-xs">
          <dt className="text-muted">{k}</dt>
          <dd className="mono [overflow-wrap:anywhere] text-ink tabular-nums">{v}</dd>
        </div>
      ))}
    </dl>
  );
}

function Remediation({ steps }: { steps: string[] }) {
  return (
    <div>
      <h3 className="text-xs font-semibold text-ink">Remediation steps</h3>
      <ol className="mt-1.5 grid list-decimal gap-1 pl-5 text-[0.8125rem] text-ink-2 marker:text-muted">
        {steps.map((r) => (
          <li key={r}>{r}</li>
        ))}
      </ol>
    </div>
  );
}

function samlFindings(r: SamlInspectResult) {
  return r.checks.map((c) => ({ id: c.id, status: c.status, label: c.label, detail: `${c.detail} expected=${c.expected} observed=${c.observed}` }));
}

function RunRow({ children, note }: { children: ReactNode; note?: string }) {
  return (
    <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5">
      {children}
      {note ? <p className="text-xs text-muted">{note}</p> : null}
    </div>
  );
}

/* ---------------------------------------------------------------- SAML preset */

function SamlPanel({ active }: { active: boolean }) {
  const { profile, tenant, sendEvidence } = useWorkbench();
  const samples = profile.samples.saml;
  const first = samples[0] as SamlSample;
  const [sampleId, setSampleId] = useState(first.id);
  const [xml, setXml] = useState(first.xml);
  const [entityId, setEntityId] = useState(first.expected_entity_id);
  const [acsUrl, setAcsUrl] = useState(first.expected_acs_url);
  const [result, setResult] = useState<SamlInspectResult | null>(null);
  const [error, setError] = useState<ErrorInfo | null>(null);
  const [busy, setBusy] = useState(false);

  const run = useCallback(
    async (input: { xml: string; entityId: string; acsUrl: string; receivedAt: string }) => {
      setBusy(true);
      setError(null);
      try {
        const res = await api.samlInspect({
          profile: profile.id,
          xml: input.xml,
          expected_entity_id: input.entityId,
          expected_acs_url: input.acsUrl,
          received_at: input.receivedAt,
        });
        setResult(res);
      } catch (e) {
        setResult(null);
        setError(errorMessage(e));
      } finally {
        setBusy(false);
      }
    },
    [profile.id],
  );

  const load = useCallback((s: SamlSample) => {
    setSampleId(s.id);
    setXml(s.xml);
    setEntityId(s.expected_entity_id);
    setAcsUrl(s.expected_acs_url);
    setResult(null);
    setError(null);
  }, []);

  const loadAndRun = useCallback(
    (s: SamlSample) => {
      load(s);
      void run({ xml: s.xml, entityId: s.expected_entity_id, acsUrl: s.expected_acs_url, receivedAt: s.received_at });
    },
    [load, run],
  );
  usePreloadedSample("saml", samples, loadAndRun);

  const sample = samples.find((s) => s.id === sampleId) ?? first;
  const blocking = result?.checks.find((c) => c.status === "block");
  const go = () => {
    if (!busy) void run({ xml, entityId, acsUrl, receivedAt: sample.received_at });
  };
  useRunShortcut("inspector", active, go);

  return (
    <div className="grid gap-4 lg:grid-cols-[minmax(0,5fr)_minmax(0,7fr)]">
      <Panel id="saml-input-heading" title="SAML 2.0 assertion" sub="Preset trace from the synthetic tenant">
        <div className="grid gap-3">
          <Field label="Sample trace" htmlFor="saml-sample">
            <select
              id="saml-sample"
              className="control"
              value={sampleId}
              data-testid="saml-sample"
              onChange={(e) => {
                const s = samples.find((x) => x.id === e.target.value);
                if (s) load(s);
              }}
            >
              {samples.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.label}
                </option>
              ))}
            </select>
          </Field>
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-1 xl:grid-cols-2">
            <Field label="Expected IdP Entity ID" htmlFor="saml-entity">
              <input id="saml-entity" className="control mono text-xs" value={entityId} onChange={(e) => setEntityId(e.target.value)} spellCheck={false} />
            </Field>
            <Field label="Expected ACS URL" htmlFor="saml-acs">
              <input id="saml-acs" className="control mono text-xs" value={acsUrl} onChange={(e) => setAcsUrl(e.target.value)} spellCheck={false} />
            </Field>
          </div>
          <Field label="Raw SAMLResponse XML (editable)" htmlFor="saml-xml" hint={<>Received at <span className="mono">{sample.received_at}</span>, deterministic demo clock</>}>
            <textarea
              id="saml-xml"
              className="control font-code"
              rows={13}
              wrap="off"
              spellCheck={false}
              value={xml}
              onChange={(e) => setXml(e.target.value)}
              data-testid="saml-xml"
            />
          </Field>
          <RunRow>
            <Button
              variant="primary"
              busy={busy}
              disabled={busy}
              icon={<ShieldCheck aria-hidden className="size-4" />}
              onClick={go}
              data-testid="run-saml"
              className="max-sm:w-full"
            >
              Inspect SAML XML
              <RunHint />
            </Button>
          </RunRow>
        </div>
      </Panel>

      <Panel
        id="saml-result-heading"
        title="Inspection result"
        sub={result ? <>Evidence <span className="mono text-ink-2">{result.evidence_id}</span></> : "Six deterministic checks"}
        actions={
          result ? (
            <>
              <span className="badge badge-accent" data-testid="pii-badge">
                <ShieldCheck aria-hidden className="size-3.5" />
                PII redacted <span className="tabular-nums">{result.pii_redactions}</span>
              </span>
              <StatusBadge status={result.status} label={result.fault_code} />
            </>
          ) : null
        }
      >
        <div aria-live="polite">
          {error ? <ErrorNote title={error.title} code={error.code}>{error.message}</ErrorNote> : null}
          {!result && !error ? (
            <EmptyState icon={<FileCode2 className="size-6" />} title="No assertion inspected yet">
              Pick a trace and run <strong className="font-semibold text-ink">Inspect SAML XML</strong> to check Entity ID, ACS URL, certificate expiry, NameID, clock skew, and signature.
            </EmptyState>
          ) : null}
          {result ? (
            <div className="grid gap-4" data-testid="saml-result" data-fault={result.fault_code}>
              <PlainHeadline code={result.fault_code} />
              <p className="text-[0.8125rem] text-ink">{blocking ? blocking.detail : "All six checks passed."}</p>
              <SamlChecks checks={result.checks} />
              <div>
                <h3 className="mb-1.5 text-xs font-semibold text-ink">Extracted metadata</h3>
                <MetaList entries={Object.entries(result.metadata)} />
              </div>
              <Remediation steps={result.remediation} />
              <FieldOutputs
                prefix="saml"
                python={() => samlPythonRepro({ evidenceId: result.evidence_id, fault: result.fault_code, entityId, acsUrl })}
                curl={() => samlCurl(acsUrl)}
                update={() => customerUpdate(result.fault_code, "saml", tenant)}
                receipt={() =>
                  auditReceipt({
                    kind: "saml.inspect",
                    profile: profile.id,
                    evidenceId: result.evidence_id,
                    faultCode: result.fault_code,
                    status: result.status,
                    inputSha256: null,
                    findings: samlFindings(result),
                  })
                }
              >
                <Button
                  variant="primary"
                  icon={<Send aria-hidden className="size-4" />}
                  data-testid="saml-send-evidence"
                  onClick={() =>
                    sendEvidence({
                      evidence_ids: [result.evidence_id],
                      fault_code: result.fault_code,
                      source: "saml",
                      summary: blocking ? blocking.detail : "SAML assertion passes all six checks.",
                    })
                  }
                >
                  Send Evidence to Comms
                </Button>
              </FieldOutputs>
            </div>
          ) : null}
        </div>
      </Panel>
    </div>
  );
}

/* ---------------------------------------------------------------- SAML paste */

function SamlPastePanel({ active }: { active: boolean }) {
  const { profile, tenant } = useWorkbench();
  const base = profile.samples.saml[0] as SamlSample;
  const [raw, setRaw] = useState("");
  const [entityId, setEntityId] = useState(base.expected_entity_id);
  const [acsUrl, setAcsUrl] = useState(base.expected_acs_url);
  const [evaluateAt, setEvaluateAt] = useState(DEMO_NOW);
  const [result, setResult] = useState<SamlPasteResult | null>(null);
  const [error, setError] = useState<ErrorInfo | null>(null);
  const [busy, setBusy] = useState(false);
  const [snippet, setSnippet] = useState<string | null>(null);

  const run = async (input = raw, o = { entityId, acsUrl, evaluateAt }) => {
    if (busy) return;
    setBusy(true);
    setError(null);
    try {
      const at = Number.isFinite(Date.parse(o.evaluateAt)) ? new Date(Date.parse(o.evaluateAt)).toISOString().replace(/\.\d{3}Z$/, "Z") : DEMO_NOW;
      setResult(await inspectPastedSaml(input, { expectedEntityId: o.entityId, expectedAcsUrl: o.acsUrl, evaluateAt: at }));
    } catch (e) {
      setResult(null);
      setError({ title: "Could not parse the pasted SAML", message: e instanceof Error ? e.message : String(e) });
    } finally {
      setBusy(false);
    }
  };
  useRunShortcut("inspector", active, () => void run());

  const blocking = result?.checks.find((c) => c.status === "block");

  return (
    <div className="grid gap-4 lg:grid-cols-[minmax(0,5fr)_minmax(0,7fr)]">
      <Panel id="saml-paste-heading" title="Paste custom SAML" sub="Raw XML, base64 SAMLResponse, or a SAMLResponse= form body">
        <div className="grid gap-3">
          <div>
            <p className="field-label">Quick broken payloads</p>
            <div className="flex flex-wrap gap-1.5 max-sm:grid max-sm:grid-cols-2">
              {SAML_SNIPPETS.map((s) => (
                <Button
                  key={s.id}
                  variant="secondary"
                  aria-pressed={snippet === s.id}
                  className="px-2.5 text-xs"
                  data-testid={`snippet-saml-${s.id}`}
                  onClick={() => {
                    const text = s.build();
                    setSnippet(s.id);
                    setRaw(text);
                    setEntityId(s.expectedEntityId);
                    setAcsUrl(s.expectedAcsUrl);
                    setEvaluateAt(s.evaluateAt);
                    void run(text, { entityId: s.expectedEntityId, acsUrl: s.expectedAcsUrl, evaluateAt: s.evaluateAt });
                  }}
                >
                  {s.label}
                </Button>
              ))}
            </div>
          </div>
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-1 xl:grid-cols-2">
            <Field label="Expected IdP Entity ID" htmlFor="paste-entity">
              <input id="paste-entity" className="control mono text-xs" value={entityId} onChange={(e) => setEntityId(e.target.value)} spellCheck={false} />
            </Field>
            <Field label="Expected ACS URL" htmlFor="paste-acs">
              <input id="paste-acs" className="control mono text-xs" value={acsUrl} onChange={(e) => setAcsUrl(e.target.value)} spellCheck={false} />
            </Field>
          </div>
          <Field label="Evaluate at (UTC)" htmlFor="paste-at" hint="Cert expiry and clock skew are judged against this instant.">
            <div className="flex gap-2">
              <input id="paste-at" className="control mono text-xs" value={evaluateAt} onChange={(e) => setEvaluateAt(e.target.value)} spellCheck={false} />
              <Button variant="secondary" className="shrink-0" onClick={() => setEvaluateAt(new Date().toISOString().replace(/\.\d{3}Z$/, "Z"))}>
                Use Now
              </Button>
            </div>
          </Field>
          <Field label="SAMLResponse" htmlFor="saml-paste">
            <textarea
              id="saml-paste"
              className="control font-code"
              rows={12}
              wrap="off"
              spellCheck={false}
              value={raw}
              placeholder="<samlp:Response …> or PHNhbWxwOlJlc3BvbnNl…"
              aria-labelledby="saml-paste-label"
              onChange={(e) => {
                setRaw(e.target.value);
                setSnippet(null);
              }}
              data-testid="saml-paste"
            />
          </Field>
          <RunRow note="Runs in your browser. Nothing is uploaded.">
            <Button
              variant="primary"
              busy={busy}
              disabled={busy}
              icon={<ShieldCheck aria-hidden className="size-4" />}
              onClick={() => void run()}
              data-testid="run-saml-paste"
              className="max-sm:w-full"
            >
              Diagnose Pasted SAML
              <RunHint />
            </Button>
          </RunRow>
        </div>
      </Panel>

      <Panel
        id="saml-paste-result"
        title="Diagnosis"
        sub={result ? <>Decoded from <span className="mono text-ink-2">{result.encoding}</span>, input sha256 <span className="mono text-ink-2">{result.input_sha256.slice(0, 12)}</span></> : "Decoded and inspected locally"}
        actions={result ? <StatusBadge status={result.status} label={result.fault_code} /> : null}
      >
        <div aria-live="polite">
          {error ? <ErrorNote title={error.title}>{error.message}</ErrorNote> : null}
          {!result && !error ? (
            <EmptyState icon={<ClipboardPaste className="size-6" />} title="Paste a SAMLResponse or pick a broken payload">
              Attributes, certificate dates, ACS URLs, audience, and signature binding are parsed right here. Base64 and deflated redirect payloads are decoded first.
            </EmptyState>
          ) : null}
          {result ? (
            <div className="grid gap-4" data-testid="saml-paste-result" data-fault={result.fault_code}>
              <p className="text-[0.8125rem] text-ink">{blocking ? blocking.detail : result.status === "warn" ? "No blockers; one check needs attention." : "All six checks passed."}</p>
              <SamlChecks checks={result.checks} />
              <div className="grid gap-4 xl:grid-cols-2">
                <div className="min-w-0">
                  <h3 className="mb-1.5 text-xs font-semibold text-ink">
                    Attributes <span className="font-normal text-muted tabular-nums">({result.attributes.length})</span>
                  </h3>
                  {result.attributes.length ? (
                    <dl className="inset grid gap-1.5 p-3 text-xs" data-testid="saml-attributes">
                      {result.attributes.map((a) => (
                        <div key={a.name} className="grid min-w-0 grid-cols-[8.5rem_minmax(0,1fr)] gap-2">
                          <dt className="mono [overflow-wrap:anywhere] text-muted">{a.name}</dt>
                          <dd className="mono [overflow-wrap:anywhere] text-ink">{a.values.join(", ") || "(empty)"}</dd>
                        </div>
                      ))}
                    </dl>
                  ) : (
                    <p className="inset p-3 text-xs text-muted">No AttributeStatement in this assertion.</p>
                  )}
                </div>
                <div className="min-w-0">
                  <h3 className="mb-1.5 text-xs font-semibold text-ink">Envelope</h3>
                  <MetaList entries={Object.entries(result.extra)} single />
                </div>
              </div>
              <div>
                <h3 className="mb-1.5 text-xs font-semibold text-ink">Certificate and timing</h3>
                <MetaList entries={Object.entries(result.metadata)} />
              </div>
              <Remediation steps={result.remediation} />
              <FieldOutputs
                prefix="saml-paste"
                python={() => samlPythonRepro({ evidenceId: result.evidence_id, fault: result.fault_code, entityId, acsUrl })}
                curl={() => samlCurl(acsUrl)}
                update={() => customerUpdate(result.fault_code, "saml", tenant)}
                receipt={() =>
                  auditReceipt({
                    kind: "saml.paste",
                    profile: profile.id,
                    evidenceId: result.evidence_id,
                    faultCode: result.fault_code,
                    status: result.status,
                    inputSha256: result.input_sha256,
                    findings: samlFindings(result),
                    extra: { encoding: result.encoding, evaluated_at: evaluateAt },
                  })
                }
              />
            </div>
          ) : null}
        </div>
      </Panel>
    </div>
  );
}

/* ---------------------------------------------------------------- SCIM preset */

function scimJson(s: ScimSample): string {
  const { hris_roster, scim_users, scim_groups, department_groups } = s;
  return JSON.stringify({ hris_roster, scim_users, scim_groups, department_groups }, null, 2);
}

function ScimPanel({ active }: { active: boolean }) {
  const { profile, tenant, sendEvidence } = useWorkbench();
  const samples = profile.samples.scim;
  const first = samples[0] as ScimSample;
  const [sampleId, setSampleId] = useState(first.id);
  const [json, setJson] = useState(() => scimJson(first));
  const [result, setResult] = useState<ScimReconcileResult | null>(null);
  const [error, setError] = useState<ErrorInfo | null>(null);
  const [busy, setBusy] = useState(false);

  const sample = samples.find((s) => s.id === sampleId) ?? first;

  const run = useCallback(
    async (raw: string) => {
      setBusy(true);
      setError(null);
      try {
        let parsed: Omit<ScimReconcileRequest, "profile">;
        try {
          parsed = JSON.parse(raw) as Omit<ScimReconcileRequest, "profile">;
        } catch {
          throw new ApiPolicyError(400, "MALFORMED_JSON", "The roster JSON is not valid. Fix the syntax and try again.");
        }
        if (!Array.isArray(parsed.hris_roster) || !Array.isArray(parsed.scim_users) || !Array.isArray(parsed.scim_groups)) {
          throw new ApiPolicyError(400, "SCHEMA_MISMATCH", "Expected hris_roster, scim_users, and scim_groups arrays.");
        }
        setResult(await api.scimReconcile({ ...parsed, profile: profile.id, department_groups: parsed.department_groups ?? {} }));
      } catch (e) {
        setResult(null);
        setError(errorMessage(e));
      } finally {
        setBusy(false);
      }
    },
    [profile.id],
  );

  const load = useCallback((s: ScimSample) => {
    setSampleId(s.id);
    setJson(scimJson(s));
    setResult(null);
    setError(null);
  }, []);
  const loadAndRun = useCallback(
    (s: ScimSample) => {
      load(s);
      void run(scimJson(s));
    },
    [load, run],
  );
  usePreloadedSample("scim", samples, loadAndRun);
  const go = () => {
    if (!busy) void run(json);
  };
  useRunShortcut("inspector", active, go);

  const pre = {
    hris: sample.hris_roster.length,
    active: sample.hris_roster.filter((r) => r.status === "active").length,
    users: sample.scim_users.length,
    groups: sample.scim_groups.length,
  };
  const scimBase = scimBaseFor(tenant.domain);
  const firstSubject = result?.conflicts[0]?.subject ?? "<externalId>";
  const replay = { method: "GET", path: `/Users?filter=${encodeURIComponent(`externalId eq "${firstSubject}"`)}`, body: null };

  return (
    <div className="grid gap-4 lg:grid-cols-[minmax(0,5fr)_minmax(0,7fr)]">
      <Panel id="scim-input-heading" title="Roster reconciliation" sub="HRIS export against SCIM /Users and /Groups">
        <div className="grid gap-3">
          <Field label="Sample sync run" htmlFor="scim-sample">
            <select
              id="scim-sample"
              className="control"
              value={sampleId}
              data-testid="scim-sample"
              onChange={(e) => {
                const s = samples.find((x) => x.id === e.target.value);
                if (s) load(s);
              }}
            >
              {samples.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.label}
                </option>
              ))}
            </select>
          </Field>
          <dl className="ledger-strip !grid-cols-4">
            {[
              ["HRIS records", pre.hris],
              ["HRIS active", pre.active],
              ["SCIM /Users", pre.users],
              ["SCIM /Groups", pre.groups],
            ].map(([k, v]) => (
              <div key={k} className="ledger-cell !col-auto !px-2.5 !py-2">
                <dt className="ledger-label">{k}</dt>
                <dd className="ledger-value text-sm">{v}</dd>
              </div>
            ))}
          </dl>
          <Field label="Roster and directory snapshot JSON (editable)" htmlFor="scim-json">
            <textarea id="scim-json" className="control font-code" rows={12} wrap="off" spellCheck={false} value={json} onChange={(e) => setJson(e.target.value)} />
          </Field>
          <RunRow>
            <Button
              variant="primary"
              busy={busy}
              disabled={busy}
              icon={<GitCompareArrows aria-hidden className="size-4" />}
              onClick={go}
              data-testid="run-scim"
              className="max-sm:w-full"
            >
              Reconcile SCIM Roster
              <RunHint />
            </Button>
          </RunRow>
        </div>
      </Panel>

      <Panel
        id="scim-result-heading"
        title="Reconciliation result"
        sub={result ? <>Evidence <span className="mono text-ink-2">{result.evidence_id}</span></> : "Conflict diagnosis"}
        actions={result ? <StatusBadge status={result.status} label={result.fault_code} /> : null}
      >
        <div aria-live="polite">
          {error ? <ErrorNote title={error.title} code={error.code}>{error.message}</ErrorNote> : null}
          {!result && !error ? (
            <EmptyState icon={<Users className="size-6" />} title="No roster reconciled yet">
              Run <strong className="font-semibold text-ink">Reconcile SCIM Roster</strong> to diff the HRIS export against SCIM /Users and /Groups.
            </EmptyState>
          ) : null}
          {result ? (
            <div className="grid gap-4" data-testid="scim-result" data-fault={result.fault_code}>
              <PlainHeadline code={result.fault_code} />
              <dl className="ledger-strip !grid-cols-3 sm:!grid-cols-6">
                {[
                  ["HRIS", result.summary.hris_records],
                  ["Active", result.summary.hris_active],
                  ["SCIM users", result.summary.scim_users],
                  ["SCIM active", result.summary.scim_active],
                  ["Groups", result.summary.scim_groups],
                  ["Conflicts", result.summary.conflicts],
                ].map(([k, v]) => (
                  <div key={k} className="ledger-cell !col-auto !px-2.5 !py-2">
                    <dt className="ledger-label">{k}</dt>
                    <dd className={cx("ledger-value text-sm", k === "Conflicts" && (result.summary.conflicts ? "text-block" : "text-pass"))}>{v}</dd>
                  </div>
                ))}
              </dl>
              {result.conflicts.length === 0 ? (
                <p className="inset p-3 text-sm text-pass">HRIS roster, SCIM users, and group memberships are fully in sync.</p>
              ) : (
                <FindingList
                  testId="scim-conflict"
                  items={result.conflicts.map((c) => ({ key: c.id, type: c.type, severity: c.severity, title: c.title, http: c.http_status, scimType: null, subject: c.subject, detail: c.detail, remediation: c.remediation }))}
                />
              )}
              <FieldOutputs
                prefix="scim"
                python={() => scimPythonRepro({ evidenceId: result.evidence_id, fault: result.fault_code, base: scimBase, replay })}
                curl={() => scimCurl(scimBase, replay)}
                update={() => customerUpdate(result.fault_code, "scim", tenant)}
                receipt={() =>
                  auditReceipt({
                    kind: "scim.reconcile",
                    profile: profile.id,
                    evidenceId: result.evidence_id,
                    faultCode: result.fault_code,
                    status: result.status,
                    inputSha256: null,
                    findings: result.conflicts.map((c) => ({ id: c.id, status: c.severity, label: c.title, detail: c.detail })),
                    extra: { summary: result.summary },
                  })
                }
              >
                <Button
                  variant="primary"
                  icon={<Send aria-hidden className="size-4" />}
                  data-testid="scim-send-evidence"
                  onClick={() =>
                    sendEvidence({
                      evidence_ids: [result.evidence_id],
                      fault_code: result.fault_code,
                      source: "scim",
                      summary: result.conflicts[0]?.detail ?? "Roster fully in sync.",
                    })
                  }
                >
                  Send Evidence to Comms
                </Button>
              </FieldOutputs>
            </div>
          ) : null}
        </div>
      </Panel>
    </div>
  );
}

function FindingList({
  items,
  testId,
}: {
  testId: string;
  items: Array<{ key: string; type?: string; severity: Status; title: string; http: number | null; scimType: string | null; subject: string; detail: string; remediation: string }>;
}) {
  return (
    <ul className="inset divide-y divide-line overflow-hidden p-0">
      {items.map((c) => (
        <li key={c.key} className="grid gap-1 px-3 py-2.5" data-testid={testId} data-type={c.type}>
          <div className="flex flex-wrap items-center gap-2">
            <StatusBadge status={c.severity} />
            <p className="text-[0.8125rem] font-semibold text-ink">{c.title}</p>
            {c.http ? <span className="badge badge-block tabular-nums">HTTP {c.http}</span> : null}
            {c.scimType ? <span className="badge badge-neutral mono">{c.scimType}</span> : null}
            <span className="mono text-xs [overflow-wrap:anywhere] text-muted">{c.subject}</span>
          </div>
          <p className="text-[0.8125rem] text-ink-2">{c.detail}</p>
          <p className="text-[0.8125rem] text-ink">
            <span className="font-semibold">Fix: </span>
            {c.remediation}
          </p>
        </li>
      ))}
    </ul>
  );
}

/* ---------------------------------------------------------------- SCIM paste */

function ScimPastePanel({ active }: { active: boolean }) {
  const { profile, tenant } = useWorkbench();
  const [raw, setRaw] = useState("");
  const [result, setResult] = useState<ScimPasteResult | null>(null);
  const [error, setError] = useState<ErrorInfo | null>(null);
  const [busy, setBusy] = useState(false);
  const [snippet, setSnippet] = useState<string | null>(null);
  const scimBase = scimBaseFor(tenant.domain);

  const run = async (input = raw) => {
    if (busy) return;
    setBusy(true);
    setError(null);
    try {
      setResult(await diagnoseScimJson(input));
    } catch (e) {
      setResult(null);
      setError({ title: "Could not diagnose the pasted JSON", message: e instanceof Error ? e.message : String(e) });
    } finally {
      setBusy(false);
    }
  };
  useRunShortcut("inspector", active, () => void run());

  return (
    <div className="grid gap-4 lg:grid-cols-[minmax(0,5fr)_minmax(0,7fr)]">
      <Panel id="scim-paste-heading" title="Paste custom SCIM JSON" sub="Error response, User, PatchOp, ListResponse, or roster snapshot">
        <div className="grid gap-3">
          <div>
            <p className="field-label">Quick broken payloads</p>
            <div className="flex flex-wrap gap-1.5 max-sm:grid max-sm:grid-cols-2">
              {SCIM_SNIPPETS.map((s) => (
                <Button
                  key={s.id}
                  variant="secondary"
                  aria-pressed={snippet === s.id}
                  className="px-2.5 text-xs"
                  data-testid={`snippet-scim-${s.id}`}
                  onClick={() => {
                    setSnippet(s.id);
                    setRaw(s.json);
                    void run(s.json);
                  }}
                >
                  {s.label}
                </Button>
              ))}
            </div>
          </div>
          <Field label="SCIM JSON body" htmlFor="scim-paste" hint="Paste the response body from the IdP provisioning log, or the request it sent.">
            <textarea
              id="scim-paste"
              className="control font-code"
              rows={16}
              wrap="off"
              spellCheck={false}
              value={raw}
              placeholder={'{ "schemas": ["urn:ietf:params:scim:api:messages:2.0:Error"], "status": "409", … }'}
              aria-labelledby="scim-paste-label"
              onChange={(e) => {
                setRaw(e.target.value);
                setSnippet(null);
              }}
              data-testid="scim-paste"
            />
          </Field>
          <RunRow note="Runs in your browser. Nothing is uploaded.">
            <Button
              variant="primary"
              busy={busy}
              disabled={busy}
              icon={<GitCompareArrows aria-hidden className="size-4" />}
              onClick={() => void run()}
              data-testid="run-scim-paste"
              className="max-sm:w-full"
            >
              Diagnose Pasted JSON
              <RunHint />
            </Button>
          </RunRow>
        </div>
      </Panel>

      <Panel
        id="scim-paste-result"
        title="Diagnosis"
        sub={result ? <>{result.kind_label}, input sha256 <span className="mono text-ink-2">{result.input_sha256.slice(0, 12)}</span></> : "Detected payload type and conflicts"}
        actions={result ? <StatusBadge status={result.status} label={result.fault_code} /> : null}
      >
        <div aria-live="polite">
          {error ? <ErrorNote title={error.title}>{error.message}</ErrorNote> : null}
          {!result && !error ? (
            <EmptyState icon={<ClipboardPaste className="size-6" />} title="Paste SCIM JSON or pick a broken payload">
              409 uniqueness and 400 / 422 invalidValue errors are explained with the exact fix. User and PatchOp bodies are linted against RFC 7643 and RFC 7644.
            </EmptyState>
          ) : null}
          {result ? (
            <div className="grid gap-4" data-testid="scim-paste-result" data-fault={result.fault_code} data-kind={result.kind}>
              <MetaList entries={[["Payload type", result.kind_label], ...result.facts]} />
              {result.findings.length === 0 ? (
                <p className="inset p-3 text-sm text-pass">No defects found. This payload should be accepted as is.</p>
              ) : (
                <FindingList
                  testId="scim-paste-finding"
                  items={result.findings.map((f) => ({ key: f.id, severity: f.severity, title: f.title, http: f.http_status, scimType: f.scim_type, subject: f.subject, detail: f.detail, remediation: f.remediation }))}
                />
              )}
              <FieldOutputs
                prefix="scim-paste"
                python={() => scimPythonRepro({ evidenceId: result.evidence_id, fault: result.fault_code, base: scimBase, replay: result.replay })}
                curl={() => scimCurl(scimBase, result.replay)}
                update={() => customerUpdate(result.fault_code, "scim", tenant)}
                receipt={() =>
                  auditReceipt({
                    kind: `scim.paste.${result.kind}`,
                    profile: profile.id,
                    evidenceId: result.evidence_id,
                    faultCode: result.fault_code,
                    status: result.status,
                    inputSha256: result.input_sha256,
                    findings: result.findings.map((f) => ({ id: f.id, status: f.severity, label: f.title, detail: f.detail })),
                  })
                }
              />
            </div>
          ) : null}
        </div>
      </Panel>
    </div>
  );
}
