import { useEffect, useMemo, useState } from "react";
import { useWorkbench, statusToLamp } from "../state";
import { api } from "../lib/api";
import {
  BEACON_KAT,
  DEMO_NOW_EPOCH,
  KNOWN_ANSWERS,
  PROVIDERS,
  hmacHash,
  importHmacKey,
  verifyBeacon,
  verifyProvider,
  type Provider,
  type ProviderVerifyResult,
} from "../lib/webhook";
import { vaultKeys, vaultSaveKey, type StoredKey, type WebhookInputs } from "../lib/storage";
import { downloadText } from "../lib/download";
import { useRunShortcut } from "../lib/hotkeys";
import { trace } from "../lib/trace";
import { PRESET_FACE } from "../lib/presets";
import type { WebhookReplayResult, WebhookSample } from "../lib/types";
import { Chip, Field, KV, MOD_KEY, Section } from "../components/bits";
import { useLoadRequest, useRunGuard, shortHash } from "./common";

const PROVIDER_ORDER: Provider[] = ["canonical", "stripe", "github", "helpscout"];

function fromSample(s: WebhookSample): WebhookInputs {
  return { provider: "canonical", secret: s.signing_secret, body: s.payload, header: s.received_signature, timestamp: DEMO_NOW_EPOCH };
}

export function WebhookWell({ active }: { active: boolean }) {
  const { profile, inputs, setInput, report, sendEvidence, notify } = useWorkbench();
  const samples = profile.samples.webhook;
  const golden = useMemo(() => {
    const face = PRESET_FACE[profile.id];
    return samples.find((s) => s.id === face.commit.sampleId) ?? samples[0] ?? null;
  }, [profile.id, samples]);

  const [w, setW] = useState<WebhookInputs>(() => inputs.webhook ?? (golden ? fromSample(golden) : { ...KNOWN_ANSWERS.github, provider: "github" }));
  const [sample, setSample] = useState<WebhookSample | null>(golden);
  const [result, setResult] = useState<ProviderVerifyResult | null>(null);
  const [replay, setReplay] = useState<WebhookReplayResult | null>(null);
  const [useVault, setUseVault] = useState(false);
  const [keys, setKeys] = useState<StoredKey[]>([]);
  const [beacon, setBeacon] = useState({ key: BEACON_KAT.key, email: BEACON_KAT.email, signature: BEACON_KAT.signature });
  const [beaconResult, setBeaconResult] = useState<{ valid: boolean; expected: string } | null>(null);
  const guard = useRunGuard();

  const vaultName = `${profile.id}:${w.provider}`;
  const vaultKey = keys.find((k) => k.name === vaultName) ?? null;

  async function run(next: WebhookInputs, withVault = useVault) {
    const isCurrent = guard();
    report("HOOK", "sync", "verifying");
    try {
      const key = withVault && vaultKey ? vaultKey.key : null;
      const res = await verifyProvider({ provider: next.provider, secret: key ? "" : next.secret, body: next.body, header: next.header, now: next.timestamp, key });
      let rep: WebhookReplayResult | null = null;
      if (next.provider === "canonical" && sample) {
        rep = await api.webhookReplay({
          profile: profile.id,
          sample_id: sample.id,
          url: sample.url,
          http_status: sample.http_status,
          received_signature: next.header,
          oauth_scopes: sample.oauth_scopes,
          required_scopes: sample.required_scopes,
          payload: next.body,
          timestamp: sample.timestamp,
        });
      }
      if (!isCurrent()) return;
      setResult(res);
      setReplay(rep);
      const lamp = !res.valid ? "fault" : rep && rep.status !== "pass" ? statusToLamp(rep.status) : "live";
      report("HOOK", lamp, res.valid ? (rep ? rep.fault_code.toLowerCase() : "verified") : "mac mismatch");
      trace("hmac", `crypto.subtle.verify ${res.algorithm} ${PROVIDERS[next.provider].header} body=${res.body_bytes}B valid=${String(res.valid)}${key ? " key=vault" : ""}`, next.body);
    } catch (e) {
      if (!isCurrent()) return;
      setResult(null);
      report("HOOK", "fault", "error");
      trace("hmac", `verify error: ${e instanceof Error ? e.message : "error"}`);
    }
  }

  useEffect(() => {
    void run(w);
    void vaultKeys().then(setKeys);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    void verifyBeacon(beacon.key, beacon.email, beacon.signature).then((r) => {
      setBeaconResult(r);
      trace("hmac", `beacon HMAC-SHA256 hex email valid=${String(r.valid)}`, beacon.email);
    });
  }, [beacon]);

  const update = (patch: Partial<WebhookInputs>) => {
    const next = { ...w, ...patch };
    setW(next);
    setInput("webhook", next);
    void run(next);
  };

  const loadSample = (s: WebhookSample) => {
    setSample(s);
    const next = fromSample(s);
    setW(next);
    setInput("webhook", next);
    // sample state updates on the next render; pass it through explicitly for this run.
    void runWithSample(next, s);
  };

  async function runWithSample(next: WebhookInputs, s: WebhookSample) {
    const isCurrent = guard();
    report("HOOK", "sync", "verifying");
    const res = await verifyProvider({ provider: "canonical", secret: next.secret, body: next.body, header: next.header, now: next.timestamp });
    const rep = await api.webhookReplay({
      profile: profile.id,
      sample_id: s.id,
      url: s.url,
      http_status: s.http_status,
      received_signature: next.header,
      oauth_scopes: s.oauth_scopes,
      required_scopes: s.required_scopes,
      payload: next.body,
      timestamp: s.timestamp,
    });
    if (!isCurrent()) return;
    setResult(res);
    setReplay(rep);
    report("HOOK", !res.valid ? "fault" : rep.status !== "pass" ? statusToLamp(rep.status) : "live", res.valid ? rep.fault_code.toLowerCase() : "mac mismatch");
    trace("hmac", `crypto.subtle.verify HMAC-SHA256 X-Signature-256 replay=${rep.fault_code} http=${rep.http_status}`, next.body);
  }

  useLoadRequest("webhook", (sampleId) => {
    const s = samples.find((x) => x.id === sampleId);
    if (s) loadSample(s);
  });

  useRunShortcut("webhook", active, () => void run(w));

  const loadKat = (p: Provider) => {
    const k = KNOWN_ANSWERS[p];
    const next: WebhookInputs = { provider: p, secret: k.secret, body: k.body, header: k.header, timestamp: k.timestamp };
    setUseVault(false);
    setW(next);
    setInput("webhook", next);
    void run(next, false);
  };

  const saveToVault = async () => {
    if (!w.secret) return;
    const key = await importHmacKey(w.secret, hmacHash(w.provider), false);
    const ok = await vaultSaveKey(vaultName, key, PROVIDERS[w.provider].algorithm);
    const all = await vaultKeys();
    setKeys(all);
    notify(ok ? `Key saved to the IndexedDB vault as a non-extractable CryptoKey (extractable=${String(key.extractable)}).` : "Vault unavailable in this browser profile.", ok ? "pass" : "warn");
  };

  const attach = () => {
    if (!replay) return;
    sendEvidence({ evidence_ids: [replay.evidence_id], fault_code: replay.fault_code, source: "webhook", summary: replay.classification });
    notify(`Evidence ${replay.evidence_id} attached to comms.`, "pass");
  };

  const spec = PROVIDERS[w.provider];

  return (
    <div className="well" data-testid="webhook-well">
      <div className="row">
        <div className="detents" role="radiogroup" aria-label="Webhook provider" data-testid="webhook-providers">
          {PROVIDER_ORDER.map((p) => (
            <button
              key={p}
              type="button"
              role="radio"
              aria-checked={w.provider === p}
              className="detent"
              data-testid={`provider-${p}`}
              onClick={() => update({ provider: p })}
            >
              {PROVIDERS[p].label}
            </button>
          ))}
        </div>
        <button type="button" className="key key--quiet key--case" onClick={() => loadKat(w.provider)} data-testid={`kat-${w.provider}`}>
          {KNOWN_ANSWERS[w.provider].label}
        </button>
        {w.provider !== "github" ? (
          <button type="button" className="key key--quiet key--case" onClick={() => loadKat("github")} data-testid="kat-github-shortcut">
            Load GitHub Golden Vector
          </button>
        ) : null}
      </div>
      <p className="body muted">
        {spec.header} · {spec.algorithm} ({spec.encoding}) over {spec.signs}. Verdict comes from crypto.subtle.verify; raw bytes are never re-serialized.
      </p>

      {samples.length ? (
        <div className="row">
          <span className="label">preset deliveries</span>
          {samples.map((s) => (
            <button key={s.id} type="button" className="key key--quiet key--case" onClick={() => loadSample(s)} data-testid={`webhook-preset-${s.id}`}>
              {s.label}
            </button>
          ))}
        </div>
      ) : null}

      <div className="grid-3">
        <Field label="signing secret" htmlFor="wh-secret">
          <input id="wh-secret" className="field" data-testid="webhook-secret" value={w.secret} spellCheck={false} autoComplete="off" onInput={(e) => update({ secret: e.currentTarget.value })} onChange={() => undefined} />
        </Field>
        <Field label={`${spec.header.toLowerCase()} header`} htmlFor="wh-header">
          <input id="wh-header" className="field" data-testid="webhook-header" value={w.header} spellCheck={false} autoComplete="off" onInput={(e) => update({ header: e.currentTarget.value })} onChange={() => undefined} />
        </Field>
        <Field label="receiver clock · unix seconds" htmlFor="wh-ts">
          <input id="wh-ts" className="field" inputMode="numeric" data-testid="webhook-clock" value={w.timestamp} spellCheck={false} autoComplete="off" onInput={(e) => update({ timestamp: e.currentTarget.value })} onChange={() => undefined} />
        </Field>
      </div>

      <Section
        label="raw request body · bytes preserved verbatim"
        id="wh-body-label"
        aside={
          <span className="mono muted" data-testid="webhook-bytes">
            {result ? `${result.body_bytes} B utf-8 · sha256 ${shortHash(result.body_sha256, 16)}${result.trailing_newline ? " · trailing \\n" : ""}` : ""}
          </span>
        }
      >
        <textarea
          className="field"
          aria-labelledby="wh-body-label"
          data-testid="webhook-body"
          rows={7}
          spellCheck={false}
          autoComplete="off"
          value={w.body}
          onInput={(e) => update({ body: e.currentTarget.value })}
          onChange={() => undefined}
          onKeyDown={(e) => {
            if (e.key === "Enter" && (e.metaKey || e.ctrlKey)) {
              e.preventDefault();
              void run(w);
            }
          }}
        />
        <div className="row">
          <button type="button" className="key" onClick={() => void run(w)} data-testid="webhook-verify">
            verify ({MOD_KEY}+enter)
          </button>
          <button type="button" className="key" onClick={() => void saveToVault()} disabled={!w.secret} data-testid="webhook-vault-save">
            Save Key to Browser Vault
          </button>
          <label className="check label">
            <input
              type="checkbox"
              checked={useVault}
              disabled={!vaultKey}
              data-testid="webhook-use-vault"
              onChange={(e) => {
                setUseVault(e.currentTarget.checked);
                void run(w, e.currentTarget.checked);
              }}
            />
            verify with vault key
          </label>
          <span className="mono muted" data-testid="webhook-vault-state">
            vault: {vaultKey ? `${vaultKey.name} · extractable=${String(vaultKey.key.extractable)}` : `${keys.length} key(s)`}
          </span>
        </div>
      </Section>

      <div aria-live="polite" className="section">
        {result ? (
          <div className={result.valid ? "verdict" : "alert"} role={result.valid ? undefined : "alert"} data-testid="webhook-verdict">
            <div className="row">
              <Chip status={result.valid ? "pass" : "block"} testId="webhook-verify-result">
                {`verified ${String(result.valid)}`}
              </Chip>
              <span className="mono">{result.algorithm}</span>
              {result.replay ? (
                <span className="mono" data-testid="webhook-replay-window">
                  age {result.replay.age_s}s · {result.replay.within ? "inside" : "outside"} 300s window
                </span>
              ) : null}
            </div>
            {result.problems.map((p) => (
              <p key={p} className="body">
                {p}
              </p>
            ))}
          </div>
        ) : null}
      </div>

      {result ? (
        <div className="recess">
          <KV
            testId="webhook-readout"
            rows={[
              ["signed bytes", `${result.signed_bytes} B`],
              ["signed payload", result.signed_preview],
              ["expected header", result.expected_header || "(no secret)"],
              ["body sha-256", result.body_sha256],
            ]}
          />
        </div>
      ) : null}

      {replay && w.provider === "canonical" ? (
        <Section label={`delivery replay · ${sample?.label ?? ""}`} id="wh-replay">
          <div className="verdict" data-testid="webhook-replay">
            <div className="row">
              <Chip status={replay.status} />
              <span className="mono" data-testid="webhook-fault">
                {replay.fault_code}
              </span>
              <span className="mono muted">http {replay.http_status} · {replay.evidence_id}</span>
            </div>
            <p className="body">{replay.classification}</p>
            <p className="body muted">{replay.retry_strategy}</p>
            <div className="row">
              <button
                type="button"
                className="key"
                data-testid="webhook-repro-download"
                onClick={() => {
                  downloadText("repro.py", replay.repro_script, "text/x-python");
                  trace("hmac", `repro.py exported lines=${replay.repro_line_count}`, replay.repro_script);
                }}
              >
                download repro.py ({replay.repro_line_count} lines)
              </button>
              <button type="button" className="key" onClick={attach} data-testid="webhook-attach">
                attach evidence to comms
              </button>
            </div>
          </div>
          <details>
            <summary className="label" style={{ cursor: "pointer", minHeight: 28, display: "flex", alignItems: "center" }}>
              python urllib repro · stdlib only
            </summary>
            <pre className="recess" data-testid="webhook-repro">
              {replay.repro_script}
            </pre>
          </details>
        </Section>
      ) : null}

      <Section label="help scout beacon secure mode · hmac-sha256 hex of customer email" id="beacon-label">
        <div className="grid-3">
          <Field label="beacon secret key" htmlFor="beacon-key">
            <input id="beacon-key" className="field" value={beacon.key} spellCheck={false} autoComplete="off" onInput={(e) => setBeacon({ ...beacon, key: e.currentTarget.value })} onChange={() => undefined} />
          </Field>
          <Field label="customer email" htmlFor="beacon-email">
            <input id="beacon-email" className="field" data-testid="beacon-email" value={beacon.email} spellCheck={false} autoComplete="off" onInput={(e) => setBeacon({ ...beacon, email: e.currentTarget.value })} onChange={() => undefined} />
          </Field>
          <Field label="signature (hex)" htmlFor="beacon-sig">
            <input id="beacon-sig" className="field" value={beacon.signature} spellCheck={false} autoComplete="off" onInput={(e) => setBeacon({ ...beacon, signature: e.currentTarget.value })} onChange={() => undefined} />
          </Field>
        </div>
        <div className="row" aria-live="polite">
          <Chip status={beaconResult?.valid ? "pass" : "block"} testId="beacon-result">
            {`beacon ${beaconResult?.valid ? "verified true" : "verified false"}`}
          </Chip>
          <span className="mono muted">expected {beaconResult?.expected ? shortHash(beaconResult.expected, 24) : "(no key)"}</span>
        </div>
      </Section>
    </div>
  );
}
