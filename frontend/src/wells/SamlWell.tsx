import { useEffect, useMemo, useState } from "react";
import { useWorkbench, statusToLamp } from "../state";
import { inspectPastedSaml, SAML_SNIPPETS, type SamlPasteResult } from "../lib/paste";
import { DEMO_NOW } from "../lib/saml";
import type { SamlExpect } from "../lib/storage";
import type { SamlSample, Status } from "../lib/types";
import { useRunShortcut } from "../lib/hotkeys";
import { trace } from "../lib/trace";
import { PRESET_FACE } from "../lib/presets";
import { Chip, Field, KV, MOD_KEY, Section } from "../components/bits";
import { CertificatePanel } from "./CertificatePanel";
import { useLoadRequest, useRunGuard, shortHash } from "./common";

const audienceFor = (acs: string) => acs.replace("/saml/acs/", "/saml/metadata/");

function expectFromSample(s: SamlSample): SamlExpect {
  return { entity: s.expected_entity_id, acs: s.expected_acs_url, audience: audienceFor(s.expected_acs_url) };
}

export const SAML_HONESTY = "Structural & security-smell inspection · Full XML-DSig C14N cryptographic verification runs server-side";

export function SamlWell({ active }: { active: boolean }) {
  const { profile, inputs, setInput, report, sendEvidence, notify } = useWorkbench();
  const samples = profile.samples.saml;
  const golden = useMemo(() => {
    const face = PRESET_FACE[profile.id];
    return samples.find((s) => s.id === face.commit.sampleId) ?? samples[0] ?? null;
  }, [profile.id, samples]);

  const [text, setText] = useState<string>(() => inputs.saml ?? golden?.xml ?? "");
  const [expect, setExpect] = useState<SamlExpect>(() => inputs.samlExpect ?? (golden ? expectFromSample(golden) : { entity: "", acs: "", audience: "" }));
  const [result, setResult] = useState<SamlPasteResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [running, setRunning] = useState(false);
  const guard = useRunGuard();

  async function run(raw: string, exp: SamlExpect) {
    const isCurrent = guard();
    setRunning(true);
    report("IDP", "sync", "parsing");
    try {
      const res = await inspectPastedSaml(raw, { expectedEntityId: exp.entity, expectedAcsUrl: exp.acs, expectedAudience: exp.audience, evaluateAt: DEMO_NOW });
      if (!isCurrent()) return;
      setResult(res);
      setError(null);
      const acs = [res.checks.find((c) => c.id === "acs_url")?.status, res.structural.find((c) => c.key === "audience")?.status];
      const clk = [res.checks.find((c) => c.id === "clock_skew")?.status, res.structural.find((c) => c.key === "conditions")?.status];
      const worst = (xs: Array<Status | undefined>): Status => (xs.includes("block") ? "block" : xs.includes("warn") ? "warn" : "pass");
      report("IDP", statusToLamp(res.verdict.status), res.verdict.code.toLowerCase());
      report("ACS", statusToLamp(worst(acs)), worst(acs) === "pass" ? "match" : "drift");
      report("CLK", statusToLamp(worst(clk)), worst(clk) === "pass" ? "in window" : "skew");
      trace(
        "saml",
        `DOMParser ${res.encoding} ${res.xml.length}B verdict=${res.verdict.code} security=${res.security.length} checks=${res.checks.length + res.structural.length}`,
        res.xml,
      );
    } catch (e) {
      if (!isCurrent()) return;
      setResult(null);
      setError(e instanceof Error ? e.message : String(e));
      report("IDP", "fault", "parse error");
      report("ACS", "off", "no input");
      report("CLK", "off", "no input");
      trace("saml", `parse rejected: ${e instanceof Error ? e.message.slice(0, 80) : "error"}`, raw);
    } finally {
      if (isCurrent()) setRunning(false);
    }
  }

  // First paint: diagnose whatever is in the well (persisted edit or the preset's golden sample).
  useEffect(() => {
    void run(text, expect);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useLoadRequest("saml", (sampleId) => {
    const s = samples.find((x) => x.id === sampleId);
    if (!s) return;
    const exp = expectFromSample(s);
    setText(s.xml);
    setExpect(exp);
    setInput("saml", s.xml);
    setInput("samlExpect", exp);
    void run(s.xml, exp);
  });

  useRunShortcut("saml", active, () => void run(text, expect));

  const onPayload = (v: string) => {
    setText(v);
    setInput("saml", v);
    void run(v, expect);
  };

  const onExpect = (k: keyof SamlExpect, v: string) => {
    const next = { ...expect, [k]: v };
    setExpect(next);
    setInput("samlExpect", next);
    void run(text, next);
  };

  const loadSnippet = (id: string) => {
    const s = SAML_SNIPPETS.find((x) => x.id === id);
    if (!s) return;
    const xml = s.build();
    const exp = { entity: s.expectedEntityId, acs: s.expectedAcsUrl, audience: s.expectedAudience };
    setText(xml);
    setExpect(exp);
    setInput("saml", xml);
    setInput("samlExpect", exp);
    void run(xml, exp);
  };

  const attach = () => {
    if (!result) return;
    sendEvidence({
      evidence_ids: [result.evidence_id],
      fault_code: result.verdict.code === "SAML_WARN" ? "SAML_OK" : result.verdict.code,
      source: "saml",
      summary: result.verdict.headline,
    });
    notify(`Evidence ${result.evidence_id} attached to comms.`, "pass");
  };

  const bytes = useMemo(() => new TextEncoder().encode(text).length, [text]);

  return (
    <div className="well" data-testid="saml-well">
      <p className="honesty" data-testid="saml-honesty">
        {SAML_HONESTY}
      </p>

      <Section label="1-click samples" id="saml-samples">
        <div className="row" data-testid="saml-samples">
          {SAML_SNIPPETS.map((s) => (
            <button key={s.id} type="button" className="key key--quiet key--case" onClick={() => loadSnippet(s.id)} data-testid={`saml-sample-${s.id}`}>
              {s.label}
            </button>
          ))}
        </div>
        <div className="row">
          <span className="label">preset traces</span>
          {samples.map((s) => (
            <button key={s.id} type="button" className="key key--quiet key--case" onClick={() => onLoadPreset(s)} data-testid={`saml-preset-${s.id}`}>
              {s.label.split(" · ")[1] ?? s.label}
            </button>
          ))}
        </div>
      </Section>

      <div className="grid-3">
        <Field label="expected idp entity id" htmlFor="saml-entity">
          <input id="saml-entity" className="field" value={expect.entity} spellCheck={false} autoComplete="off" onInput={(e) => onExpect("entity", e.currentTarget.value)} onChange={() => undefined} />
        </Field>
        <Field label="expected acs url" htmlFor="saml-acs">
          <input id="saml-acs" className="field" value={expect.acs} spellCheck={false} autoComplete="off" onInput={(e) => onExpect("acs", e.currentTarget.value)} onChange={() => undefined} />
        </Field>
        <Field label="expected audience" htmlFor="saml-aud">
          <input id="saml-aud" className="field" value={expect.audience} spellCheck={false} autoComplete="off" onInput={(e) => onExpect("audience", e.currentTarget.value)} onChange={() => undefined} />
        </Field>
      </div>

      <Section
        label="samlresponse payload · xml, base64 post, form body, or redirect deflate"
        id="saml-payload-label"
        aside={
          <span className="mono muted" data-testid="saml-bytes">
            {bytes} B{result ? ` · ${result.encoding} · sha256 ${shortHash(result.input_sha256)}` : ""}
          </span>
        }
      >
        <textarea
          className="field"
          aria-labelledby="saml-payload-label"
          data-testid="saml-input"
          rows={12}
          spellCheck={false}
          autoComplete="off"
          autoCorrect="off"
          autoCapitalize="off"
          value={text}
          onInput={(e) => onPayload(e.currentTarget.value)}
          onChange={() => undefined}
          onKeyDown={(e) => {
            if (e.key === "Enter" && (e.metaKey || e.ctrlKey)) {
              e.preventDefault();
              void run(text, expect);
            }
          }}
        />
        <div className="row">
          <button type="button" className="key" onClick={() => void run(text, expect)} data-testid="saml-inspect">
            inspect ({MOD_KEY}+enter)
          </button>
          <span className="mono muted">receiver clock {DEMO_NOW}</span>
        </div>
      </Section>

      <div aria-live="polite" className="section">
        {error ? (
          <div className="alert" role="alert" data-testid="saml-error">
            <strong className="label" style={{ color: "inherit" }}>
              parse rejected
            </strong>
            <span>{error}</span>
          </div>
        ) : null}
        {result && result.security.length > 0 ? (
          <div className="alert" role="alert" data-testid="saml-security-alert">
            {result.security.map((f, i) => (
              <p key={`${f.code}-${i}`}>
                <strong>
                  {f.code}
                  {f.cve ? ` · ${f.cve}` : ""}
                </strong>
                {": "}
                {f.title}. {f.detail}
              </p>
            ))}
          </div>
        ) : null}
        {result ? (
          <div className="verdict" data-testid="saml-verdict">
            <div className="row">
              <Chip status={result.verdict.status} testId="saml-verdict-chip" />
              <span className="mono" data-testid="saml-fault">
                {result.verdict.code}
              </span>
              <span className="mono muted">{result.evidence_id}</span>
              {running ? <span className="label">running</span> : null}
            </div>
            <p className="body">{result.verdict.headline}</p>
            <div className="row">
              <button type="button" className="key" onClick={attach} data-testid="saml-attach">
                attach evidence to comms
              </button>
            </div>
          </div>
        ) : null}
      </div>

      {result ? (
        <div className="split split--2">
          <Section label="checks" id="saml-checks">
            <div className="scroll-x">
              <table className="checks" data-testid="saml-checks-table">
                <thead>
                  <tr>
                    <th scope="col" className="label">check</th>
                    <th scope="col" className="label">state</th>
                    <th scope="col" className="label">observed</th>
                  </tr>
                </thead>
                <tbody>
                  {result.checks.map((c) => (
                    <tr key={c.id} data-testid={`saml-check-${c.id}`}>
                      <th scope="row" className="body">{c.label}</th>
                      <td>
                        <Chip status={c.status} />
                      </td>
                      <td className="mono">
                        {c.observed}
                        <span className="body muted" style={{ display: "block" }}>
                          {c.detail}
                        </span>
                      </td>
                    </tr>
                  ))}
                  {result.structural.map((c) => (
                    <tr key={c.key} data-testid={`saml-check-${c.key}`}>
                      <th scope="row" className="body">{c.label}</th>
                      <td>
                        <Chip status={c.status} />
                      </td>
                      <td className="mono">
                        {c.observed}
                        <span className="body muted" style={{ display: "block" }}>
                          {c.detail}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Section>
          <div className="section">
            <Section label="assertion readout" id="saml-meta">
              <div className="recess">
                <KV
                  testId="saml-metadata"
                  rows={[
                    ...Object.entries(result.metadata).filter(([k]) => !k.startsWith("Cert")),
                    ...Object.entries(result.extra),
                  ].map(([k, v]) => [k.toLowerCase(), v] as [string, string])}
                />
              </div>
            </Section>
            <Section label={`attribute statement · ${result.attributes.length} · pii redacted`} id="saml-attrs">
              <div className="recess">
                {result.attributes.length ? (
                  <KV rows={result.attributes.map((a) => [a.name, a.values.join(", ") || "(empty)"])} />
                ) : (
                  <p className="body muted">No AttributeStatement values.</p>
                )}
              </div>
            </Section>
            <Section label="remediation" id="saml-fix">
              <ol className="body" style={{ display: "grid", gap: 4 }}>
                {result.remediation.map((r, i) => (
                  <li key={r}>
                    <span className="mono muted">{i + 1}. </span>
                    {r}
                  </li>
                ))}
              </ol>
            </Section>
          </div>
        </div>
      ) : null}

      <CertificatePanel embedded={result?.embedded_cert_b64 ?? null} issueInstant={result?.metadata["IssueInstant"] ?? null} />

      {result ? (
        <details>
          <summary className="label" style={{ cursor: "pointer", minHeight: 28, display: "flex", alignItems: "center" }}>
            redacted xml · rendered as text nodes only
          </summary>
          <pre className="recess" data-testid="saml-redacted">
            {result.redacted_xml}
          </pre>
        </details>
      ) : null}
    </div>
  );

  function onLoadPreset(s: SamlSample) {
    const exp = expectFromSample(s);
    setText(s.xml);
    setExpect(exp);
    setInput("saml", s.xml);
    setInput("samlExpect", exp);
    void run(s.xml, exp);
  }
}
