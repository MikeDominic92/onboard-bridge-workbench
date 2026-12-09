import { useEffect, useMemo, useState } from "react";
import { useWorkbench, statusToLamp } from "../state";
import { diagnoseScimJson, SCIM_SNIPPETS, SCIM_TYPES, scimTypeSnippet, type ScimPasteResult } from "../lib/paste";
import { useRunShortcut } from "../lib/hotkeys";
import { trace } from "../lib/trace";
import { PRESET_FACE } from "../lib/presets";
import type { ScimSample } from "../lib/types";
import { Chip, KV, MOD_KEY, Section } from "../components/bits";
import { useLoadRequest, useRunGuard, shortHash } from "./common";

const rosterJson = (s: ScimSample) =>
  JSON.stringify({ hris_roster: s.hris_roster, scim_users: s.scim_users, scim_groups: s.scim_groups, department_groups: s.department_groups }, null, 2);

export function ScimWell({ active }: { active: boolean }) {
  const { profile, inputs, setInput, report, sendEvidence, notify } = useWorkbench();
  const samples = profile.samples.scim;
  const golden = useMemo(() => {
    const face = PRESET_FACE[profile.id];
    return samples.find((s) => s.id === face.commit.sampleId) ?? samples.find((s) => s.expected_fault !== "SCIM_OK") ?? samples[0] ?? null;
  }, [profile.id, samples]);

  const [text, setText] = useState(() => inputs.scim ?? (golden ? rosterJson(golden) : scimTypeSnippet("uniqueness")));
  const [result, setResult] = useState<ScimPasteResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const guard = useRunGuard();

  async function run(raw: string) {
    const isCurrent = guard();
    report("DIR", "sync", "classifying", "scim");
    try {
      const res = await diagnoseScimJson(raw);
      if (!isCurrent()) return;
      setResult(res);
      setError(null);
      report("DIR", statusToLamp(res.status), res.fault_code.toLowerCase(), "scim");
      trace("scim", `RFC 7644 classify kind=${res.kind} fault=${res.fault_code} findings=${res.findings.length}`, raw);
    } catch (e) {
      if (!isCurrent()) return;
      setResult(null);
      setError(e instanceof Error ? e.message : String(e));
      report("DIR", "fault", "invalid json", "scim");
      trace("scim", `classify rejected: ${e instanceof Error ? e.message.slice(0, 80) : "error"}`, raw);
    }
  }

  useEffect(() => {
    void run(text);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const set = (v: string) => {
    setText(v);
    setInput("scim", v);
    void run(v);
  };

  useLoadRequest("scim", (sampleId) => {
    const s = samples.find((x) => x.id === sampleId);
    if (s) set(rosterJson(s));
  });

  useRunShortcut("scim", active, () => void run(text));

  const attach = () => {
    if (!result) return;
    const top = result.findings[0];
    sendEvidence({ evidence_ids: [result.evidence_id], fault_code: result.fault_code, source: "scim", summary: top ? `${top.title}: ${top.detail}` : "SCIM payload is clean." });
    notify(`Evidence ${result.evidence_id} attached to comms.`, "pass");
  };

  return (
    <div className="well" data-testid="scim-well">
      <Section label="rfc 7644 scimtype quick tests · all 10" id="scim-types">
        <div className="row" data-testid="scim-type-chips">
          {SCIM_TYPES.map((t) => (
            <button key={t.scimType} type="button" className="key key--quiet key--case" onClick={() => set(scimTypeSnippet(t.scimType))} data-testid={`scim-type-${t.scimType}`}>
              {t.status} {t.scimType}
            </button>
          ))}
        </div>
      </Section>
      <div className="row">
        <span className="label">payloads</span>
        {SCIM_SNIPPETS.map((s) => (
          <button key={s.id} type="button" className="key key--quiet key--case" onClick={() => set(s.json)} data-testid={`scim-snippet-${s.id}`}>
            {s.label}
          </button>
        ))}
      </div>
      <div className="row">
        <span className="label">preset rosters</span>
        {samples.map((s) => (
          <button key={s.id} type="button" className="key key--quiet key--case" onClick={() => set(rosterJson(s))} data-testid={`scim-preset-${s.id}`}>
            {s.label}
          </button>
        ))}
      </div>

      <Section
        label="scim json · error, user, patchop, listresponse, or hris roster snapshot"
        id="scim-input-label"
        aside={<span className="mono muted">{result ? `${result.kind_label} · sha256 ${shortHash(result.input_sha256)}` : ""}</span>}
      >
        <textarea
          className="field"
          aria-labelledby="scim-input-label"
          data-testid="scim-input"
          rows={12}
          spellCheck={false}
          autoComplete="off"
          value={text}
          onInput={(e) => set(e.currentTarget.value)}
          onChange={() => undefined}
          onKeyDown={(e) => {
            if (e.key === "Enter" && (e.metaKey || e.ctrlKey)) {
              e.preventDefault();
              void run(text);
            }
          }}
        />
        <div className="row">
          <button type="button" className="key" onClick={() => void run(text)} data-testid="scim-classify">
            classify ({MOD_KEY}+enter)
          </button>
        </div>
      </Section>

      <div aria-live="polite" className="section">
        {error ? (
          <div className="alert" role="alert" data-testid="scim-error">
            {error}
          </div>
        ) : null}
        {result ? (
          <div className="verdict" data-testid="scim-verdict">
            <div className="row">
              <Chip status={result.status} />
              <span className="mono" data-testid="scim-fault">
                {result.fault_code}
              </span>
              <span className="mono muted">{result.evidence_id}</span>
            </div>
            <div className="recess">
              <KV rows={[["kind", result.kind_label], ...result.facts]} />
            </div>
            <div className="row">
              <button type="button" className="key" onClick={attach} data-testid="scim-attach">
                attach evidence to comms
              </button>
            </div>
          </div>
        ) : null}
      </div>

      {result && result.findings.length ? (
        <div className="scroll-x">
          <table className="checks" data-testid="scim-findings">
            <thead>
              <tr>
                <th scope="col" className="label">finding</th>
                <th scope="col" className="label">http · scimtype</th>
                <th scope="col" className="label">detail and fix</th>
              </tr>
            </thead>
            <tbody>
              {result.findings.map((f) => (
                <tr key={f.id}>
                  <th scope="row" className="body">
                    <Chip status={f.severity} /> {f.title}
                  </th>
                  <td className="mono" data-testid="scim-finding-type">
                    {f.http_status ?? "n/a"} · {f.scim_type ?? "none"}
                  </td>
                  <td className="body">
                    {f.detail}
                    <span className="muted" style={{ display: "block" }}>
                      {f.remediation}
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : null}
      {result?.roster ? (
        <p className="mono muted" data-testid="scim-roster-summary">
          hris {result.roster.summary.hris_records} ({result.roster.summary.hris_active} active) · scim users {result.roster.summary.scim_users} · groups{" "}
          {result.roster.summary.scim_groups} · conflicts {result.roster.summary.conflicts}
        </p>
      ) : null}
    </div>
  );
}
