import { useCallback, useState } from "react";
import { Check, ClipboardCopy, Download, Equal, FileCode2, Play, Send, ShieldAlert, ShieldCheck, Timer } from "lucide-react";
import { useWorkbench } from "../state";
import { api } from "../lib/api";
import { errorMessage, usePreloadedSample, type ErrorInfo } from "../hooks";
import type { WebhookReplayResult, WebhookSample } from "../lib/types";
import { SIGNING_SCHEME } from "../lib/webhook";
import { copyText, downloadText } from "../lib/download";
import { Button, Card, CardHeader, EmptyState, ErrorNote, Field, Kpi, StatusBadge } from "../components/ui";

export function WebhookView() {
  const { profile, sendEvidence, notify } = useWorkbench();
  const samples = profile.samples.webhook;
  const first = samples[0] as WebhookSample;
  const [sampleId, setSampleId] = useState(first.id);
  const [status, setStatus] = useState(String(first.http_status));
  const [signature, setSignature] = useState(first.received_signature);
  const [scopes, setScopes] = useState(first.oauth_scopes.join(" "));
  const [payload, setPayload] = useState(first.payload);
  const [result, setResult] = useState<WebhookReplayResult | null>(null);
  const [error, setError] = useState<ErrorInfo | null>(null);
  const [busy, setBusy] = useState(false);
  const [copied, setCopied] = useState(false);
  const sample = samples.find((s) => s.id === sampleId) ?? first;

  const run = useCallback(
    async (s: WebhookSample, input: { status: string; signature: string; scopes: string; payload: string }) => {
      setBusy(true);
      setError(null);
      setCopied(false);
      try {
        const code = Number.parseInt(input.status, 10);
        setResult(
          await api.webhookReplay({
            profile: profile.id,
            sample_id: s.id,
            url: s.url,
            http_status: Number.isFinite(code) ? code : 0,
            received_signature: input.signature,
            oauth_scopes: input.scopes.split(/[\s,]+/).filter(Boolean),
            required_scopes: s.required_scopes,
            payload: input.payload,
            timestamp: s.timestamp,
          }),
        );
      } catch (e) {
        setResult(null);
        setError(errorMessage(e));
      } finally {
        setBusy(false);
      }
    },
    [profile.id],
  );

  const load = useCallback((s: WebhookSample) => {
    setSampleId(s.id);
    setStatus(String(s.http_status));
    setSignature(s.received_signature);
    setScopes(s.oauth_scopes.join(" "));
    setPayload(s.payload);
    setResult(null);
    setError(null);
  }, []);
  const loadAndRun = useCallback(
    (s: WebhookSample) => {
      load(s);
      void run(s, { status: String(s.http_status), signature: s.received_signature, scopes: s.oauth_scopes.join(" "), payload: s.payload });
    },
    [load, run],
  );
  usePreloadedSample("webhook", samples, loadAndRun);

  const lines = result ? result.repro_script.replace(/\n$/, "").split("\n") : [];

  return (
    <div className="grid gap-4">
      <div className="min-w-0">
        <p className="eyebrow">Webhook replay</p>
        <h1 className="text-xl font-semibold tracking-tight text-ink">Webhook Replay and 20-Line Python Repro Builder</h1>
      </div>
      <div className="grid gap-4 lg:grid-cols-[minmax(0,5fr)_minmax(0,7fr)]">
        <Card className="p-4 sm:p-5" aria-labelledby="wh-input-heading">
          <CardHeader id="wh-input-heading" eyebrow="Failing delivery" title="Delivery to replay" />
          <div className="mt-4 grid gap-3">
            <Field label="Sample delivery" htmlFor="wh-sample">
              <select
                id="wh-sample"
                className="control"
                value={sampleId}
                data-testid="webhook-sample"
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
            <div className="inset grid gap-1 p-3 text-xs">
              <p className="text-muted">
                Target <span className="mono [overflow-wrap:anywhere] text-ink">POST {sample.url}</span>
              </p>
              <p className="text-muted">
                Timestamp <span className="mono text-ink">{sample.timestamp}</span> · signing input{" "}
                <span className="mono text-ink">{sample.signing_scheme ?? SIGNING_SCHEME}</span>
              </p>
            </div>
            <dl className="grid grid-cols-3 gap-3">
              <Kpi label="Attempts" value={sample.attempts} size="sm" />
              <Kpi label="Latency" value={`${sample.latency_ms.toLocaleString("en-US")} ms`} size="sm" />
              <Kpi label="Retry-After" value={sample.retry_after_s === null ? "—" : `${sample.retry_after_s} s`} size="sm" />
            </dl>
            <div className="grid gap-3 sm:grid-cols-[8rem_minmax(0,1fr)]">
              <Field label="HTTP status" htmlFor="wh-status">
                <input
                  id="wh-status"
                  className="control mono tabular-nums"
                  inputMode="numeric"
                  value={status}
                  onChange={(e) => setStatus(e.target.value.replace(/[^\d]/g, "").slice(0, 3))}
                  data-testid="webhook-status"
                />
              </Field>
              <Field label="Granted OAuth scopes" htmlFor="wh-scopes" hint={<>Required: <span className="mono">{sample.required_scopes.join(" ")}</span></>}>
                <input id="wh-scopes" className="control mono text-xs" value={scopes} onChange={(e) => setScopes(e.target.value)} spellCheck={false} />
              </Field>
            </div>
            <Field label="Received X-Signature-256 (hex)" htmlFor="wh-sig">
              <input id="wh-sig" className="control mono text-xs" value={signature} onChange={(e) => setSignature(e.target.value)} spellCheck={false} />
            </Field>
            <Field label="Raw JSON body (signed byte-for-byte)" htmlFor="wh-payload">
              <textarea id="wh-payload" className="control font-code" rows={7} spellCheck={false} value={payload} onChange={(e) => setPayload(e.target.value)} />
            </Field>
            <Button
              variant="primary"
              busy={busy}
              disabled={busy}
              icon={<Play aria-hidden className="size-4" />}
              onClick={() => void run(sample, { status, signature, scopes, payload })}
              data-testid="run-webhook"
              className="w-full sm:w-auto sm:justify-self-start"
            >
              Replay Webhook &amp; Build Repro
            </Button>
          </div>
        </Card>

        <div className="grid min-w-0 content-start gap-4" aria-live="polite">
          {error ? <ErrorNote title={error.title} code={error.code}>{error.message}</ErrorNote> : null}
          {!result && !error ? (
            <Card className="p-4 sm:p-5">
              <EmptyState icon={<FileCode2 className="size-6" />} title="No delivery replayed yet">
                Run <strong className="font-semibold text-ink">Replay Webhook &amp; Build Repro</strong> to verify the HMAC-SHA256 signature, classify the HTTP fault, and generate a scrubbed 20-line Python repro.
              </EmptyState>
            </Card>
          ) : null}
          {result ? (
            <>
              <Card className="p-4 sm:p-5" aria-labelledby="hmac-heading">
                <CardHeader
                  id="hmac-heading"
                  eyebrow="Signature verification"
                  title="HMAC-SHA256 verification"
                  actions={<StatusBadge status={result.status} label={result.fault_code} />}
                />
                <div className="mt-4 grid gap-3 md:grid-cols-2" data-testid="webhook-result" data-fault={result.fault_code}>
                  <div className="inset min-w-0 p-3">
                    <p className="text-xs font-semibold text-muted">Expected (recomputed with tenant secret)</p>
                    <p className="hash mt-1 text-ink" data-testid="expected-signature">
                      {result.expected_signature}
                    </p>
                  </div>
                  <div className="inset min-w-0 p-3">
                    <p className="text-xs font-semibold text-muted">Received on delivery</p>
                    <p className="hash mt-1 text-ink">{result.received_signature || "(empty)"}</p>
                  </div>
                </div>
                <div className="mt-3 flex flex-wrap items-center gap-2">
                  {result.signature_match ? (
                    <span className="badge badge-pass" data-testid="hmac-match">
                      <ShieldCheck aria-hidden className="size-3.5" /> Signatures match
                    </span>
                  ) : (
                    <span className="badge badge-block" data-testid="hmac-match">
                      <ShieldAlert aria-hidden className="size-3.5" /> Signature mismatch
                    </span>
                  )}
                  <span className="badge badge-neutral">
                    <Equal aria-hidden className="size-3.5" /> Constant-time compare
                  </span>
                  <span className="badge badge-neutral tabular-nums">HTTP {result.http_status}</span>
                  {result.missing_scopes.length ? (
                    <span className="badge badge-block">Missing scope: {result.missing_scopes.join(", ")}</span>
                  ) : null}
                </div>
                <dl className="mt-4 grid gap-3 text-sm md:grid-cols-2">
                  <div className="min-w-0">
                    <dt className="text-xs font-semibold text-muted">HTTP fault classification</dt>
                    <dd className="mt-1 text-ink">{result.classification}</dd>
                  </div>
                  <div className="min-w-0">
                    <dt className="flex items-center gap-1 text-xs font-semibold text-muted">
                      <Timer aria-hidden className="size-3.5" /> Retry / backoff strategy
                    </dt>
                    <dd className="mt-1 text-ink">{result.retry_strategy}</dd>
                  </div>
                </dl>
              </Card>

              <Card className="p-4 sm:p-5" aria-labelledby="repro-heading">
                <CardHeader
                  id="repro-heading"
                  eyebrow={`Evidence ${result.evidence_id} · ${result.pii_redactions} PII field(s) scrubbed`}
                  title="Scrubbed 20-line Python urllib minimal repro"
                  actions={
                    <span className={`badge ${result.repro_line_count === 20 ? "badge-pass" : "badge-warn"} tabular-nums`} data-testid="repro-lines">
                      {result.repro_line_count} lines
                    </span>
                  }
                />
                <pre className="code-block mt-3" data-testid="repro-script" aria-label="Python repro script">
                  <code>
                    {lines.map((l, i) => (
                      <span key={i} className="block">
                        <span aria-hidden className="mr-4 inline-block w-5 text-right text-muted select-none tabular-nums">
                          {i + 1}
                        </span>
                        {l}
                      </span>
                    ))}
                  </code>
                </pre>
                <div className="mt-3 flex flex-wrap gap-2">
                  <Button
                    variant="secondary"
                    icon={copied ? <Check aria-hidden className="size-4" /> : <ClipboardCopy aria-hidden className="size-4" />}
                    data-testid="copy-repro"
                    onClick={async () => {
                      const ok = await copyText(result.repro_script);
                      setCopied(ok);
                      notify(ok ? "Python repro copied to clipboard." : "Clipboard unavailable. Use Download repro.py instead.", ok ? "pass" : "warn");
                    }}
                  >
                    {copied ? "Copied" : "Copy Python Repro"}
                  </Button>
                  <Button
                    variant="secondary"
                    icon={<Download aria-hidden className="size-4" />}
                    data-testid="download-repro"
                    onClick={() => downloadText("repro.py", result.repro_script, "text/x-python")}
                  >
                    Download repro.py
                  </Button>
                  <Button
                    variant="primary"
                    icon={<Send aria-hidden className="size-4" />}
                    data-testid="webhook-send-evidence"
                    onClick={() =>
                      sendEvidence({
                        evidence_ids: [result.evidence_id],
                        fault_code: result.fault_code,
                        source: "webhook",
                        summary: result.classification,
                      })
                    }
                  >
                    Send Evidence to Comms Desk
                  </Button>
                </div>
              </Card>
            </>
          ) : null}
        </div>
      </div>
    </div>
  );
}
