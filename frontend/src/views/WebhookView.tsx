import { useCallback, useEffect, useRef, useState } from "react";
import { Download, FileCode2, FlaskConical, Play, Send, ShieldAlert, ShieldCheck, Timer } from "lucide-react";
import { useWorkbench } from "../state";
import { api } from "../lib/api";
import { errorMessage, usePreloadedSample, type ErrorInfo } from "../hooks";
import { useRunShortcut } from "../lib/hotkeys";
import type { WebhookReplayResult, WebhookSample } from "../lib/types";
import { SIGNING_SCHEME, signingInput } from "../lib/webhook";
import { hmacSha256Hex, timingSafeEqual } from "../lib/crypto";
import { DEMO_NOW } from "../lib/saml";
import { downloadText } from "../lib/download";
import { auditReceipt, curlCommand, customerUpdate } from "../lib/fieldOutputs";
import { Button, EmptyState, ErrorNote, Field, Panel, PlainHeadline, RunHint, StatusBadge, cx } from "../components/ui";
import { FieldOutputs } from "../components/FieldOutputs";

/* ---------------------------------------------------------------- signature lab model */

type Scheme = "canonical" | "raw" | "ts-raw";

const SCHEMES: Array<{ id: Scheme; label: string; describe: string }> = [
  { id: "canonical", label: "Canonical JSON body", describe: "HMAC over sorted-key, whitespace-free JSON (OnboardBridge server)" },
  { id: "raw", label: "Raw body bytes", describe: "HMAC over the body exactly as typed" },
  { id: "ts-raw", label: "timestamp.body", describe: "HMAC over X-Timestamp + \".\" + raw body (replay protected)" },
];

const TOLERANCE_S = 300;

function schemeInput(scheme: Scheme, payload: string, ts: string): string {
  if (scheme === "canonical") return signingInput(payload);
  if (scheme === "raw") return payload;
  return `${ts}.${payload}`;
}

const normalizeSig = (s: string) => s.trim().replace(/^sha256=/i, "").toLowerCase();

function tsSeconds(ts: string): number | null {
  const t = ts.trim();
  if (/^\d{9,11}$/.test(t)) return Number(t);
  const ms = Date.parse(t);
  return Number.isFinite(ms) ? Math.floor(ms / 1000) : null;
}

interface LabState {
  expected: string;
  received: string;
  match: boolean;
  firstMismatch: number | null;
  differing: number;
  bytes: number;
  preview: string;
  probe: Array<{ id: Scheme; label: string; match: boolean }>;
  ageS: number | null;
}

async function computeLab(o: { secret: string; ts: string; scheme: Scheme; payload: string; received: string }): Promise<LabState> {
  const input = schemeInput(o.scheme, o.payload, o.ts);
  const expected = await hmacSha256Hex(o.secret, input);
  const received = normalizeSig(o.received);
  let firstMismatch: number | null = null;
  let differing = 0;
  const len = Math.max(expected.length, received.length);
  for (let i = 0; i < len; i++) {
    if (expected[i] !== received[i]) {
      differing++;
      if (firstMismatch === null) firstMismatch = i;
    }
  }
  const probe = await Promise.all(
    SCHEMES.map(async (s) => ({ id: s.id, label: s.label, match: timingSafeEqual(await hmacSha256Hex(o.secret, schemeInput(s.id, o.payload, o.ts)), received) })),
  );
  const ts = tsSeconds(o.ts);
  return {
    expected,
    received,
    match: timingSafeEqual(expected, received),
    firstMismatch,
    differing,
    bytes: new TextEncoder().encode(input).length,
    preview: input.length > 180 ? `${input.slice(0, 180)}…` : input,
    probe,
    ageS: ts === null ? null : Math.floor(Date.parse(DEMO_NOW) / 1000) - ts,
  };
}

/** Renders a hex digest with every character that differs from `other` marked. */
function DiffHex({ value, other, testId }: { value: string; other: string; testId?: string }) {
  if (!value) return <p className="diff-hex text-muted">(empty)</p>;
  return (
    <p className="diff-hex text-ink" data-testid={testId}>
      {value.split("").map((ch, i) => (other[i] === ch ? <span key={i}>{ch}</span> : <mark key={i}>{ch}</mark>))}
    </p>
  );
}

/* ---------------------------------------------------------------- view */

export function WebhookView() {
  const { profile, tenant, sendEvidence } = useWorkbench();
  const samples = profile.samples.webhook;
  const first = samples[0] as WebhookSample;
  const [sampleId, setSampleId] = useState(first.id);
  const [status, setStatus] = useState(String(first.http_status));
  const [signature, setSignature] = useState(first.received_signature);
  const [scopes, setScopes] = useState(first.oauth_scopes.join(" "));
  const [payload, setPayload] = useState(first.payload);
  const [secret, setSecret] = useState(first.signing_secret);
  const [timestamp, setTimestamp] = useState(first.timestamp);
  const [scheme, setScheme] = useState<Scheme>("canonical");
  const [lab, setLab] = useState<LabState | null>(null);
  const [result, setResult] = useState<WebhookReplayResult | null>(null);
  const [error, setError] = useState<ErrorInfo | null>(null);
  const [busy, setBusy] = useState(false);
  const sample = samples.find((s) => s.id === sampleId) ?? first;

  // Live WebCrypto recompute on every keystroke; stale async results are dropped.
  const labRun = useRef(0);
  useEffect(() => {
    const n = ++labRun.current;
    computeLab({ secret, ts: timestamp, scheme, payload, received: signature }).then(
      (s) => n === labRun.current && setLab(s),
      () => n === labRun.current && setLab(null),
    );
  }, [secret, timestamp, scheme, payload, signature]);

  const run = useCallback(
    async (s: WebhookSample, input: { status: string; signature: string; scopes: string; payload: string }) => {
      setBusy(true);
      setError(null);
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
    setSecret(s.signing_secret);
    setTimestamp(s.timestamp);
    setScheme("canonical");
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
  const go = () => {
    if (!busy) void run(sample, { status, signature, scopes, payload });
  };
  useRunShortcut("webhooks", true, go);

  const lines = result ? result.repro_script.replace(/\n$/, "").split("\n") : [];
  const matchingOther = lab?.probe.find((p) => p.match && p.id !== scheme);
  // The timestamp only matters when it is part of the signed bytes (replay-protected scheme).
  const tsSigned = scheme === "ts-raw";
  const stale = tsSigned && lab?.ageS != null && Math.abs(lab.ageS) > TOLERANCE_S;

  return (
    <div className="grid gap-5">
      <div className="min-w-0">
        <h1 className="text-lg font-semibold text-ink">
          Alert Delivery <span className="mono text-xs font-medium text-muted">Webhook replay</span>
        </h1>
        <p className="text-xs text-muted">Resend a failed customer alert, prove whether its security signature matches (HMAC-SHA256), and export a 20-line Python repro.</p>
      </div>
      <div className="grid gap-4 lg:grid-cols-2">
        <Panel id="wh-input-heading" title="Delivery to replay" sub={<span className="mono [overflow-wrap:anywhere]">POST {sample.url}</span>}>
          <div className="grid gap-3">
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
            <dl className="ledger-strip !grid-cols-3">
              {[
                ["Attempts", String(sample.attempts)],
                ["Latency", `${sample.latency_ms.toLocaleString("en-US")} ms`],
                ["Retry-After", sample.retry_after_s === null ? "none" : `${sample.retry_after_s} s`],
              ].map(([k, v]) => (
                <div key={k} className="ledger-cell !col-auto !px-2.5 !py-2">
                  <dt className="ledger-label">{k}</dt>
                  <dd className="ledger-value text-sm">{v}</dd>
                </div>
              ))}
            </dl>
            <div className="grid gap-3 sm:grid-cols-[7rem_minmax(0,1fr)]">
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
            <Field label="Received X-Signature-256" htmlFor="wh-sig" hint="Hex digest, with or without the sha256= prefix.">
              <input id="wh-sig" className="control mono text-xs" value={signature} onChange={(e) => setSignature(e.target.value)} spellCheck={false} data-testid="webhook-signature" />
            </Field>
            <Field label="Raw JSON body" htmlFor="wh-payload">
              <textarea id="wh-payload" className="control font-code" rows={7} spellCheck={false} value={payload} onChange={(e) => setPayload(e.target.value)} data-testid="webhook-payload" />
            </Field>
            <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5">
              <Button
                variant="primary"
                busy={busy}
                disabled={busy}
                icon={<Play aria-hidden className="size-4" />}
                onClick={go}
                data-testid="run-webhook"
                className="max-sm:w-full"
              >
                Replay Webhook &amp; Build Repro
                <RunHint />
              </Button>
              <p className="text-xs text-muted">
                Server scheme: <span className="mono">{sample.signing_scheme ?? SIGNING_SCHEME}</span>
              </p>
            </div>
          </div>
        </Panel>

        <Panel
          id="wh-lab-heading"
          title={
            <span className="inline-flex items-center gap-1.5">
              <FlaskConical aria-hidden className="size-4 text-muted" /> HMAC-SHA256 signature lab
            </span>
          }
          sub="Recomputed live with WebCrypto as you type. Nothing is sent."
          actions={
            lab ? (
              lab.match ? (
                <span className="badge badge-pass" data-testid="lab-match">
                  <ShieldCheck aria-hidden className="size-3.5" /> Verified
                </span>
              ) : (
                <span className="badge badge-block" data-testid="lab-match">
                  <ShieldAlert aria-hidden className="size-3.5" /> Mismatch
                </span>
              )
            ) : null
          }
          testId="signature-lab"
        >
          <div className="grid gap-3">
            <div className="grid gap-3 sm:grid-cols-2">
              <Field label="Signing secret (test value)" htmlFor="lab-secret">
                <input id="lab-secret" className="control mono text-xs" value={secret} onChange={(e) => setSecret(e.target.value)} spellCheck={false} autoComplete="off" data-testid="lab-secret" />
              </Field>
              <Field label="X-Timestamp header" htmlFor="lab-ts">
                <input id="lab-ts" className="control mono text-xs" value={timestamp} onChange={(e) => setTimestamp(e.target.value)} spellCheck={false} data-testid="lab-timestamp" />
              </Field>
            </div>
            <Field label="Signing scheme" htmlFor="lab-scheme" hint={SCHEMES.find((s) => s.id === scheme)?.describe}>
              <select id="lab-scheme" className="control" value={scheme} onChange={(e) => setScheme(e.target.value as Scheme)} data-testid="lab-scheme">
                {SCHEMES.map((s) => (
                  <option key={s.id} value={s.id}>
                    {s.label}
                  </option>
                ))}
              </select>
            </Field>
            {lab ? (
              <div className="grid gap-3" aria-live="polite">
                <div className="inset grid gap-1 p-3">
                  <p className="flex flex-wrap justify-between gap-2 text-xs text-muted">
                    <span>Signed bytes</span>
                    <span className="mono tabular-nums">{lab.bytes.toLocaleString("en-US")} B</span>
                  </p>
                  <p className="mono text-[0.6875rem] break-all text-ink-2">{lab.preview || "(empty body)"}</p>
                </div>
                <div className="grid gap-2">
                  <div className="min-w-0">
                    <p className="text-xs font-medium text-muted">Expected X-Signature-256</p>
                    <p className="mono text-xs text-muted">sha256=</p>
                    <DiffHex value={lab.expected} other={lab.received} testId="lab-expected" />
                  </div>
                  <div className="min-w-0">
                    <p className="text-xs font-medium text-muted">Received</p>
                    <DiffHex value={lab.received} other={lab.expected} />
                  </div>
                </div>
                <dl className="ledger-strip !grid-cols-3">
                  <div className="ledger-cell !col-auto !px-2.5 !py-2">
                    <dt className="ledger-label">First mismatch</dt>
                    <dd className={cx("ledger-value text-sm", lab.match ? "text-pass" : "text-block")} data-testid="lab-offset">
                      {lab.firstMismatch === null ? "none" : `offset ${lab.firstMismatch}`}
                    </dd>
                  </div>
                  <div className="ledger-cell !col-auto !px-2.5 !py-2">
                    <dt className="ledger-label">Differing hex</dt>
                    <dd className="ledger-value text-sm">
                      {lab.differing}
                      <span className="text-xs font-medium text-muted">/64</span>
                    </dd>
                  </div>
                  <div className="ledger-cell !col-auto !px-2.5 !py-2">
                    <dt className="ledger-label">Timestamp</dt>
                    <dd className={cx("ledger-value text-sm", stale ? "text-warn" : "text-ink")} title="Age against the deterministic demo clock">
                      {!tsSigned ? "not signed" : lab.ageS === null ? "unparsed" : `${lab.ageS}s old`}
                    </dd>
                  </div>
                </dl>
                <p className="text-xs text-ink-2" data-testid="lab-diagnosis">
                  {lab.match
                    ? "Signature verified with a constant-time compare. Sender and receiver agree on secret, scheme, and bytes."
                    : matchingOther
                      ? `Received signature matches the "${matchingOther.label}" scheme instead. The sender signs different bytes than this receiver verifies.`
                      : lab.received.length !== 64
                        ? `Received value is ${lab.received.length} hex chars; a SHA-256 digest is 64. Check for a truncated header or a missing prefix strip.`
                        : "No scheme reproduces the received signature with this secret: the two ends hold different secrets (rotation drift) or the body changed in transit."}
                  {stale ? ` The signed timestamp is ${Math.abs(lab.ageS ?? 0)}s from the demo clock, outside a ${TOLERANCE_S}s replay window, so a strict receiver also rejects it as stale.` : ""}
                </p>
              </div>
            ) : (
              <p className="text-xs text-muted">Computing…</p>
            )}
          </div>
        </Panel>
      </div>

      <div className="grid min-w-0 content-start gap-4" aria-live="polite">
        {error ? <ErrorNote title={error.title} code={error.code}>{error.message}</ErrorNote> : null}
        {!result && !error ? (
          <div className="panel">
            <div className="panel-body">
              <EmptyState icon={<FileCode2 className="size-6" />} title="No delivery replayed yet">
                Run <strong className="font-semibold text-ink">Replay Webhook &amp; Build Repro</strong> to verify against the tenant secret, classify the HTTP fault, and generate a scrubbed 20-line Python repro.
              </EmptyState>
            </div>
          </div>
        ) : null}
        {result ? (
          <div className="grid gap-4 xl:grid-cols-[minmax(0,5fr)_minmax(0,7fr)]">
            <Panel id="hmac-heading" title="Replay verdict" sub={<>Evidence <span className="mono text-ink-2">{result.evidence_id}</span></>} actions={<StatusBadge status={result.status} label={result.fault_code} />}>
              <div className="grid gap-3" data-testid="webhook-result" data-fault={result.fault_code}>
                <PlainHeadline code={result.fault_code} />
                <div className="flex flex-wrap items-center gap-2">
                  {result.signature_match ? (
                    <span className="badge badge-pass" data-testid="hmac-match">
                      <ShieldCheck aria-hidden className="size-3.5" /> Signatures match
                    </span>
                  ) : (
                    <span className="badge badge-block" data-testid="hmac-match">
                      <ShieldAlert aria-hidden className="size-3.5" /> Signature mismatch
                    </span>
                  )}
                  <span className="badge badge-neutral">Constant-time compare</span>
                  <span className="badge badge-neutral tabular-nums">HTTP {result.http_status}</span>
                  {result.missing_scopes.length ? <span className="badge badge-block">Missing scope: {result.missing_scopes.join(", ")}</span> : null}
                </div>
                <div className="inset grid gap-2 p-3">
                  <div className="min-w-0">
                    <p className="text-xs font-medium text-muted">Expected (server recompute with tenant secret)</p>
                    <p className="hash text-ink" data-testid="expected-signature">
                      {result.expected_signature}
                    </p>
                  </div>
                  <div className="min-w-0">
                    <p className="text-xs font-medium text-muted">Received on delivery</p>
                    <p className="hash text-ink">{result.received_signature || "(empty)"}</p>
                  </div>
                </div>
                <dl className="grid gap-3 text-[0.8125rem]">
                  <div className="min-w-0">
                    <dt className="text-xs font-medium text-muted">HTTP fault classification</dt>
                    <dd className="mt-0.5 text-ink">{result.classification}</dd>
                  </div>
                  <div className="min-w-0">
                    <dt className="flex items-center gap-1 text-xs font-medium text-muted">
                      <Timer aria-hidden className="size-3.5" /> Retry and backoff strategy
                    </dt>
                    <dd className="mt-0.5 text-ink">{result.retry_strategy}</dd>
                  </div>
                </dl>
              </div>
            </Panel>

            <Panel
              id="repro-heading"
              title="Scrubbed 20-line Python urllib repro"
              sub={`${result.pii_redactions} PII field(s) scrubbed, secret read from WEBHOOK_SIGNING_SECRET`}
              actions={
                <span className={`badge ${result.repro_line_count === 20 ? "badge-pass" : "badge-warn"} tabular-nums`} data-testid="repro-lines">
                  {result.repro_line_count} lines
                </span>
              }
            >
              <pre className="code-block" data-testid="repro-script" aria-label="Python repro script">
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
              <div className="mt-3">
                <FieldOutputs
                  prefix="webhook"
                  python={() => result.repro_script}
                  curl={() =>
                    curlCommand({
                      method: "POST",
                      url: sample.url,
                      headers: [
                        ["Content-Type", "application/json"],
                        ["X-Timestamp", timestamp],
                        ["X-Signature-256", `sha256=${lab?.expected ?? result.expected_signature}`],
                      ],
                      body: payload,
                    })
                  }
                  update={() => customerUpdate(result.fault_code, "webhook", tenant)}
                  receipt={() =>
                    auditReceipt({
                      kind: "webhook.replay",
                      profile: profile.id,
                      evidenceId: result.evidence_id,
                      faultCode: result.fault_code,
                      status: result.status,
                      inputSha256: null,
                      findings: [
                        { id: "hmac", status: result.signature_match ? "pass" : "block", label: "HMAC-SHA256", detail: `expected=${result.expected_signature} received=${result.received_signature}` },
                        { id: "http", status: result.status, label: `HTTP ${result.http_status}`, detail: result.classification },
                      ],
                      extra: { lab: lab ? { scheme, first_mismatch_offset: lab.firstMismatch, differing_hex: lab.differing } : null },
                    })
                  }
                >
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
                    Send Evidence to Comms
                  </Button>
                </FieldOutputs>
              </div>
            </Panel>
          </div>
        ) : null}
      </div>
    </div>
  );
}
