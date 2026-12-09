import { useEffect, useMemo, useState } from "react";
import { useWorkbench } from "../state";
import { CsvError, dryRunCsv, presetCsv, type DryRunResult, type RowAction } from "../lib/hrisCsv";
import { canonicalJson, sha256Hex } from "../lib/crypto";
import { downloadText } from "../lib/download";
import { trace } from "../lib/trace";
import { PRESET_FACE } from "../lib/presets";
import type { Status } from "../lib/types";
import { Chip, Section } from "../components/bits";

const ACTION_STATUS: Record<RowAction, Status> = {
  ASSIGN: "pass",
  SKIP_MANAGER: "warn",
  SKIP_DEPT: "warn",
  BLOCK_DUPLICATE: "block",
  DEPROVISION: "warn",
  REJECT_ROW: "block",
};

const COUNTERS: Array<[keyof DryRunResult["counts"], string]> = [
  ["assigned", "assigned"],
  ["skipped_missing_manager", "skipped missing manager"],
  ["skipped_missing_dept", "skipped missing dept"],
  ["duplicate_emails", "duplicate emails"],
  ["deprovisioned", "deprovisioned"],
  ["rejected_rows", "rejected rows"],
  ["total_rows", "total rows"],
];

export function HrisWell() {
  const { profile, inputs, setInput, report, sendEvidence, notify } = useWorkbench();
  const fallback = useMemo(() => presetCsv(profile.tenant.domain, PRESET_FACE[profile.id].csvPrefix), [profile.id, profile.tenant.domain]);
  const [text, setText] = useState(inputs.csv ?? fallback);

  const outcome = useMemo((): { result: DryRunResult | null; error: string | null } => {
    try {
      return { result: dryRunCsv(text), error: null };
    } catch (e) {
      return { result: null, error: e instanceof CsvError ? e.message : `Could not parse CSV: ${e instanceof Error ? e.message : String(e)}` };
    }
  }, [text]);

  useEffect(() => {
    const r = outcome.result;
    if (!r) {
      report("DIR", "fault", "csv rejected", "hris");
      trace("hris", `CSV dry-run rejected: ${outcome.error ?? ""}`.slice(0, 120), text);
      return;
    }
    const blocking = r.counts.duplicate_emails + r.counts.rejected_rows;
    const warn = r.counts.skipped_missing_dept + r.counts.skipped_missing_manager;
    report("DIR", blocking ? "fault" : warn ? "wait" : "live", `${r.counts.assigned}/${r.counts.total_rows} assign`, "hris");
    const c = r.counts;
    trace("hris", `CSV dry-run rows=${c.total_rows} assign=${c.assigned} skip_mgr=${c.skipped_missing_manager} skip_dept=${c.skipped_missing_dept} dup=${c.duplicate_emails} deprov=${c.deprovisioned}`, text);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [outcome]);

  const set = (v: string) => {
    setText(v);
    setInput("csv", v);
  };

  async function report_() {
    if (!outcome.result) return null;
    const body = {
      report_type: "onboardbridge.hris_dry_run.v1",
      profile: profile.id,
      tenant: profile.tenant.domain,
      seed: 20261207,
      input_sha256: await sha256Hex(text),
      counts: outcome.result.counts,
      fault_code: outcome.result.fault_code,
      rows: outcome.result.rows,
    };
    return { ...body, report_sha256: await sha256Hex(canonicalJson(body)) };
  }

  const download = async () => {
    const r = await report_();
    if (!r) return;
    downloadText("hris-dry-run.json", JSON.stringify(r, null, 2) + "\n", "application/json");
    trace("hris", `dry-run report exported sha256=${r.report_sha256.slice(0, 16)}`, JSON.stringify(r));
  };

  const attach = async () => {
    const r = await report_();
    if (!r || !outcome.result) return;
    const c = outcome.result.counts;
    const evidence = `EV-HRIS-${r.input_sha256.slice(0, 8).toUpperCase()}`;
    sendEvidence({
      evidence_ids: [evidence],
      fault_code: outcome.result.fault_code,
      source: "scim",
      summary: `HRIS dry run: ${c.assigned} assigned, ${c.skipped_missing_manager} skipped for missing manager, ${c.skipped_missing_dept} skipped for missing department, ${c.duplicate_emails} duplicate emails, ${c.deprovisioned} deprovisioned.`,
    });
    notify(`Dry-run evidence ${evidence} attached to comms.`, "pass");
  };

  const r = outcome.result;

  return (
    <div className="well" data-testid="hris-well">
      <p className="body">
        Edit any line of the HRIS export. The dry run recomputes on every keystroke and previews exactly what a provisioning commit would do, before anything is written.
      </p>
      <div aria-live="polite">
        {outcome.error ? (
          <div className="alert" role="alert" data-testid="hris-error">
            {outcome.error}
          </div>
        ) : null}
        {r ? (
          <dl className="counters" data-testid="hris-counters">
            {COUNTERS.map(([k, label]) => (
              <div key={k}>
                <dt className="label">{label}</dt>
                <dd data-testid={`hris-count-${k}`}>{r.counts[k]}</dd>
              </div>
            ))}
          </dl>
        ) : null}
      </div>

      <Section
        label="hris roster csv · employee_id,email,full_name,department,manager_id,status"
        id="hris-csv-label"
        aside={
          <button type="button" className="key key--quiet" onClick={() => set(fallback)} data-testid="hris-restore">
            restore preset roster
          </button>
        }
      >
        <textarea
          className="field"
          aria-labelledby="hris-csv-label"
          data-testid="hris-input"
          rows={12}
          spellCheck={false}
          autoComplete="off"
          value={text}
          onInput={(e) => set(e.currentTarget.value)}
          onChange={() => undefined}
        />
        <p className="label">manager_id ROOT marks the top of the org chart</p>
      </Section>

      <div className="row">
        <button type="button" className="key" onClick={() => void download()} disabled={!r} data-testid="hris-download">
          download dry-run report (.json)
        </button>
        <button type="button" className="key" onClick={() => void attach()} disabled={!r} data-testid="hris-attach">
          attach evidence to comms
        </button>
        {r ? <span className="mono muted">fault {r.fault_code}</span> : null}
      </div>

      {r ? (
        <div className="scroll-x">
          <table className="checks" data-testid="hris-preview">
            <thead>
              <tr>
                <th scope="col" className="label">line</th>
                <th scope="col" className="label">employee</th>
                <th scope="col" className="label">action</th>
                <th scope="col" className="label">reason</th>
              </tr>
            </thead>
            <tbody>
              {r.rows.map((row) => (
                <tr key={`${row.line}-${row.employee_id}`}>
                  <td className="mono">{row.line}</td>
                  <td className="mono">
                    {row.employee_id || "(empty)"}
                    <span className="body muted" style={{ display: "block" }}>
                      {row.full_name}
                    </span>
                  </td>
                  <td>
                    <Chip status={ACTION_STATUS[row.action]}>{row.action}</Chip>
                  </td>
                  <td className="body">{row.reason}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : null}
    </div>
  );
}
