import { useCallback, useEffect, useState } from "react";
import { FileCode2, GitCompareArrows, KeyRound, Send, ShieldCheck, Users } from "lucide-react";
import { useWorkbench } from "../state";
import { errorMessage, usePreloadedSample, type ErrorInfo } from "../hooks";
import { api } from "../lib/api";
import {
  ApiPolicyError,
  type SamlInspectResult,
  type SamlSample,
  type ScimReconcileRequest,
  type ScimReconcileResult,
  type ScimSample,
} from "../lib/types";
import { Button, Card, CardHeader, EmptyState, ErrorNote, Field, Kpi, Segmented, StatusBadge } from "../components/ui";

type Mode = "saml" | "scim";

export function InspectorView() {
  const { preload } = useWorkbench();
  const [mode, setMode] = useState<Mode>(preload?.kind === "scim" ? "scim" : "saml");
  useEffect(() => {
    if (preload && preload.kind !== "webhook") setMode(preload.kind);
  }, [preload]);

  return (
    <div className="grid gap-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="min-w-0">
          <p className="eyebrow">White-box inspector</p>
          <h1 className="text-xl font-semibold tracking-tight text-ink">SAML and SCIM Inspector</h1>
        </div>
        <Segmented<Mode>
          label="Inspector mode"
          value={mode}
          onChange={setMode}
          options={[
            { value: "saml", label: "SAML 2.0 XML Inspector", icon: <KeyRound aria-hidden className="size-4" /> },
            { value: "scim", label: "SCIM / HRIS Reconciler", icon: <Users aria-hidden className="size-4" /> },
          ]}
        />
      </div>
      <div hidden={mode !== "saml"}>
        <SamlPanel />
      </div>
      <div hidden={mode !== "scim"}>
        <ScimPanel />
      </div>
    </div>
  );
}


/* ---------------------------------------------------------------- SAML */

function SamlPanel() {
  const { profile, sendEvidence } = useWorkbench();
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

  return (
    <div className="grid gap-4 lg:grid-cols-[minmax(0,5fr)_minmax(0,7fr)]">
      <Card className="p-4 sm:p-5" aria-labelledby="saml-input-heading">
        <CardHeader id="saml-input-heading" eyebrow="Raw trace" title="SAML 2.0 assertion" />
        <div className="mt-4 grid gap-3">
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
          <Field label="Expected IdP Entity ID" htmlFor="saml-entity">
            <input id="saml-entity" className="control mono text-xs" value={entityId} onChange={(e) => setEntityId(e.target.value)} spellCheck={false} />
          </Field>
          <Field label="Expected ACS URL" htmlFor="saml-acs">
            <input id="saml-acs" className="control mono text-xs" value={acsUrl} onChange={(e) => setAcsUrl(e.target.value)} spellCheck={false} />
          </Field>
          <Field label="Raw SAMLResponse XML (editable)" htmlFor="saml-xml" hint={<>Received at <span className="mono">{sample.received_at}</span> · deterministic demo clock</>}>
            <textarea
              id="saml-xml"
              className="control font-code"
              rows={14}
              wrap="off"
              spellCheck={false}
              value={xml}
              onChange={(e) => setXml(e.target.value)}
              data-testid="saml-xml"
            />
          </Field>
          <Button
            variant="primary"
            busy={busy}
            disabled={busy}
            icon={<ShieldCheck aria-hidden className="size-4" />}
            onClick={() => void run({ xml, entityId, acsUrl, receivedAt: sample.received_at })}
            data-testid="run-saml"
            className="w-full sm:w-auto sm:justify-self-start"
          >
            Inspect SAML XML
          </Button>
        </div>
      </Card>

      <Card className="p-4 sm:p-5" aria-labelledby="saml-result-heading">
        <CardHeader
          id="saml-result-heading"
          eyebrow="Deterministic checks"
          title="Inspection result"
          actions={
            result ? (
              <>
                <span className="badge badge-accent" data-testid="pii-badge">
                  <ShieldCheck aria-hidden className="size-3.5" />
                  PII redacted · <span className="tabular-nums">{result.pii_redactions}</span>
                </span>
                <StatusBadge status={result.status} label={result.fault_code} />
              </>
            ) : null
          }
        />
        <div className="mt-4" aria-live="polite">
          {error ? <ErrorNote title={error.title} code={error.code}>{error.message}</ErrorNote> : null}
          {!result && !error ? (
            <EmptyState icon={<FileCode2 className="size-6" />} title="No assertion inspected yet">
              Pick a trace and run <strong className="font-semibold text-ink">Inspect SAML XML</strong> to check Entity ID, ACS URL, certificate expiry, NameID, clock skew, and signature.
            </EmptyState>
          ) : null}
          {result ? (
            <div className="grid gap-4" data-testid="saml-result" data-fault={result.fault_code}>
              <p className="text-sm text-ink-2">
                Evidence <span className="mono font-medium text-ink">{result.evidence_id}</span> ·{" "}
                {blocking ? blocking.detail : "All six checks passed."}
              </p>
              <ul className="grid gap-2 sm:grid-cols-2 xl:grid-cols-3">
                {result.checks.map((c) => (
                  <li key={c.id} className="inset p-3" data-testid={`check-${c.id}`} data-status={c.status}>
                    <div className="flex items-center justify-between gap-2">
                      <p className="text-sm font-semibold text-ink">{c.label}</p>
                      <StatusBadge status={c.status} />
                    </div>
                    <p className="mt-1.5 text-xs text-ink-2">{c.detail}</p>
                    <dl className="mt-2 grid gap-1 text-xs">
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

              <div>
                <h3 className="text-sm font-semibold text-ink">Extracted metadata</h3>
                <dl className="inset mt-2 grid gap-x-6 gap-y-2 p-3 sm:grid-cols-2">
                  {Object.entries(result.metadata).map(([k, v]) => (
                    <div key={k} className="grid min-w-0 grid-cols-[9.5rem_minmax(0,1fr)] gap-2 text-xs">
                      <dt className="text-muted">{k}</dt>
                      <dd className="mono [overflow-wrap:anywhere] text-ink tabular-nums">{v}</dd>
                    </div>
                  ))}
                </dl>
              </div>

              <div>
                <h3 className="text-sm font-semibold text-ink">Remediation steps</h3>
                <ol className="mt-2 grid list-decimal gap-1.5 pl-5 text-sm text-ink-2 marker:text-muted">
                  {result.remediation.map((r) => (
                    <li key={r}>{r}</li>
                  ))}
                </ol>
              </div>

              <Button
                variant="primary"
                icon={<Send aria-hidden className="size-4" />}
                className="justify-self-start"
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
                Send Evidence to Comms Desk
              </Button>
            </div>
          ) : null}
        </div>
      </Card>
    </div>
  );
}

/* ---------------------------------------------------------------- SCIM */

function scimJson(s: ScimSample): string {
  const { hris_roster, scim_users, scim_groups, department_groups } = s;
  return JSON.stringify({ hris_roster, scim_users, scim_groups, department_groups }, null, 2);
}

function ScimPanel() {
  const { profile, sendEvidence } = useWorkbench();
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

  const pre = {
    hris: sample.hris_roster.length,
    active: sample.hris_roster.filter((r) => r.status === "active").length,
    users: sample.scim_users.length,
    groups: sample.scim_groups.length,
  };

  return (
    <div className="grid gap-4 lg:grid-cols-[minmax(0,5fr)_minmax(0,7fr)]">
      <Card className="p-4 sm:p-5" aria-labelledby="scim-input-heading">
        <CardHeader id="scim-input-heading" eyebrow="HRIS roster vs SCIM directory" title="Roster reconciliation" />
        <div className="mt-4 grid gap-3">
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
          <dl className="inset grid grid-cols-2 gap-3 p-3 sm:grid-cols-4">
            <Kpi label="HRIS records" value={pre.hris} size="sm" />
            <Kpi label="HRIS active" value={pre.active} size="sm" />
            <Kpi label="SCIM /Users" value={pre.users} size="sm" />
            <Kpi label="SCIM /Groups" value={pre.groups} size="sm" />
          </dl>
          <Field label="Roster + directory snapshot JSON (editable)" htmlFor="scim-json">
            <textarea
              id="scim-json"
              className="control font-code"
              rows={12}
              wrap="off"
              spellCheck={false}
              value={json}
              onChange={(e) => setJson(e.target.value)}
            />
          </Field>
          <Button
            variant="primary"
            busy={busy}
            disabled={busy}
            icon={<GitCompareArrows aria-hidden className="size-4" />}
            onClick={() => void run(json)}
            data-testid="run-scim"
            className="w-full sm:w-auto sm:justify-self-start"
          >
            Reconcile SCIM Roster
          </Button>
        </div>
      </Card>

      <Card className="p-4 sm:p-5" aria-labelledby="scim-result-heading">
        <CardHeader
          id="scim-result-heading"
          eyebrow="Conflict diagnosis"
          title="Reconciliation result"
          actions={result ? <StatusBadge status={result.status} label={result.fault_code} /> : null}
        />
        <div className="mt-4" aria-live="polite">
          {error ? <ErrorNote title={error.title} code={error.code}>{error.message}</ErrorNote> : null}
          {!result && !error ? (
            <EmptyState icon={<Users className="size-6" />} title="No roster reconciled yet">
              Run <strong className="font-semibold text-ink">Reconcile SCIM Roster</strong> to diff the HRIS export against SCIM /Users and /Groups.
            </EmptyState>
          ) : null}
          {result ? (
            <div className="grid gap-4" data-testid="scim-result" data-fault={result.fault_code}>
              <dl className="grid grid-cols-3 gap-3 sm:grid-cols-6">
                <Kpi label="HRIS" value={result.summary.hris_records} size="sm" />
                <Kpi label="Active" value={result.summary.hris_active} size="sm" />
                <Kpi label="SCIM users" value={result.summary.scim_users} size="sm" />
                <Kpi label="SCIM active" value={result.summary.scim_active} size="sm" />
                <Kpi label="Groups" value={result.summary.scim_groups} size="sm" />
                <Kpi label="Conflicts" value={result.summary.conflicts} size="sm" tone={result.summary.conflicts ? "block" : "pass"} />
              </dl>
              <p className="text-sm text-ink-2">
                Evidence <span className="mono font-medium text-ink">{result.evidence_id}</span>
              </p>
              {result.conflicts.length === 0 ? (
                <p className="inset p-3 text-sm text-pass">HRIS roster, SCIM users, and group memberships are fully in sync.</p>
              ) : (
                <ul className="grid gap-2">
                  {result.conflicts.map((c) => (
                    <li key={c.id} className="inset p-3" data-testid="scim-conflict" data-type={c.type}>
                      <div className="flex flex-wrap items-center gap-2">
                        <StatusBadge status={c.severity} />
                        <p className="text-sm font-semibold text-ink">{c.title}</p>
                        {c.http_status ? <span className="badge badge-block tabular-nums">HTTP {c.http_status}</span> : null}
                        <span className="mono text-xs text-muted">{c.subject}</span>
                      </div>
                      <p className="mt-1.5 text-sm text-ink-2">{c.detail}</p>
                      <p className="mt-1.5 text-sm text-ink">
                        <span className="font-semibold">Remediation: </span>
                        {c.remediation}
                      </p>
                    </li>
                  ))}
                </ul>
              )}
              <Button
                variant="primary"
                icon={<Send aria-hidden className="size-4" />}
                className="justify-self-start"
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
                Send Evidence to Comms Desk
              </Button>
            </div>
          ) : null}
        </div>
      </Card>
    </div>
  );
}
