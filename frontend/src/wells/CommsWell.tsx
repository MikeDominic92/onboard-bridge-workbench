import { useCallback, useEffect, useMemo, useState } from "react";
import { useWorkbench } from "../state";
import { api } from "../lib/api";
import { countWords, jargonFreeScore, WORD_LIMIT } from "../lib/comms";
import { countPiiLeaks } from "../lib/redact";
import { ROI_DEFAULTS, ROI_LIMITS, clampRoi, computeRoi } from "../lib/roi";
import type { RoiInputs, StoredDraft } from "../lib/storage";
import { ApiPolicyError, type CommsDraftResult, type Receipt } from "../lib/types";
import { useRunShortcut } from "../lib/hotkeys";
import { trace } from "../lib/trace";
import { Chip, Field, KV, MOD_KEY, Section } from "../components/bits";

const money = (n: number) => `$${n.toLocaleString("en-US", { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;

const ROI_FIELDS: Array<{ key: keyof RoiInputs; label: string; unit: string }> = [
  { key: "tickets", label: "monthly support tickets", unit: "tickets" },
  { key: "deflection", label: "expected deflection %", unit: "%" },
  { key: "costPerTicket", label: "average cost per ticket ($)", unit: "$" },
  { key: "seHoursSaved", label: "se onboarding hours saved / rollout", unit: "h" },
  { key: "rollouts", label: "rollouts per year", unit: "rollouts" },
];

function errText(e: unknown): { code: string; message: string } {
  if (e instanceof ApiPolicyError) return { code: `HTTP ${e.status} ${e.code}`, message: e.message };
  return { code: "error", message: e instanceof Error ? e.message : String(e) };
}

export function CommsWell({ active }: { active: boolean }) {
  const { profile, evidence, receipts, inputs, setInput, refreshLedger, refreshEvents, notify, notes, setNotes, report } = useWorkbench();
  const [unverified, setUnverified] = useState(false);
  const [draft, setDraft] = useState<CommsDraftResult | null>(null);
  const saved = inputs.comms;
  const [subject, setSubject] = useState(saved?.subject ?? "");
  const [body, setBody] = useState(saved?.body ?? "");
  const [approver, setApprover] = useState(saved?.approver ?? "");
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState<"draft" | "approve" | "reject" | "verify" | null>(null);
  const [error, setError] = useState<{ code: string; message: string } | null>(null);
  const [lastReceipt, setLastReceipt] = useState<Receipt | null>(null);
  const [issued, setIssued] = useState<StoredDraft[]>([]);

  const loadIssued = useCallback(async () => {
    const all = await api.drafts();
    const mine = all.filter((d) => d.profile === profile.id);
    setIssued(mine);
    return mine;
  }, [profile.id]);

  // Reload restores the issued draft list and the draft being edited from the vault.
  useEffect(() => {
    void loadIssued().then((mine) => {
      if (saved) {
        const d = mine.find((x) => x.draft_id === saved.draft_id);
        if (d) setDraft(d.result);
      }
    });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const persistEditor = (patch: Partial<{ subject: string; body: string; approver: string }>, d = draft) => {
    if (!d) return;
    setInput("comms", { draft_id: d.draft_id, subject: patch.subject ?? subject, body: patch.body ?? body, approver: patch.approver ?? approver });
  };

  const words = countWords(body);
  const jargon = jargonFreeScore(body);
  const leaks = countPiiLeaks(`${subject}\n${body}`);

  async function generate() {
    setBusy("draft");
    setError(null);
    setLastReceipt(null);
    try {
      const res = await api.commsDraft({
        profile: profile.id,
        evidence_ids: evidence.evidence_ids,
        fault_code: evidence.fault_code,
        root_cause_verified: !unverified,
        summary: evidence.summary,
      });
      setDraft(res);
      setSubject(res.email.subject);
      setBody(res.email.body);
      persistEditor({ subject: res.email.subject, body: res.email.body }, res);
      trace("store", `draft issued ${res.draft_id} words=${res.email.word_count}`, res.email.body);
      await loadIssued();
    } catch (e) {
      setDraft(null);
      setError(errText(e));
      trace("receipt", `draft blocked ${errText(e).code}`);
    } finally {
      setBusy(null);
    }
  }

  async function decide(kind: "approve" | "reject") {
    if (!draft) return;
    setBusy(kind);
    setError(null);
    try {
      const res = await api.commsApprove({
        profile: profile.id,
        draft_id: draft.draft_id,
        decision: kind,
        approver,
        note,
        subject,
        body,
        evidence_ids: draft.escalation.evidence_ids,
        fault_code: draft.escalation.fault_code,
      });
      setLastReceipt(res.receipt);
      await Promise.all([refreshLedger(), refreshEvents(), loadIssued()]);
      notify(`${kind === "approve" ? "Approved" : "Rejected"} by ${approver.trim()}. Receipt #${res.receipt.sequence} chained (SHA-256).`, kind === "approve" ? "pass" : "warn");
    } catch (e) {
      setError(errText(e));
    } finally {
      setBusy(null);
    }
  }

  async function verifyChain() {
    setBusy("verify");
    report("TEST", "sync", "chain", "ledger");
    try {
      const res = await refreshLedger();
      if (res) {
        report("TEST", res.valid ? "live" : "fault", res.valid ? "chain ok" : "chain broken", "ledger");
        trace("receipt", `chain verify ${res.verified}/${res.total} valid=${String(res.valid)}`, res.receipts.at(-1)?.receipt_hash ?? "");
        notify(res.valid ? `Chain valid: ${res.verified}/${res.total} links verified.` : `Chain broken at receipt #${res.broken_at}.`, res.valid ? "pass" : "block");
      }
    } finally {
      setBusy(null);
    }
  }

  useRunShortcut("comms", active, () => {
    if (!draft && !busy) void generate();
    else if (!busy) void verifyChain();
  });

  const chain = receipts;
  const ledger = useMemo(() => (chain ? [...chain.receipts].reverse().slice(0, 12) : []), [chain]);
  const decided = issued.find((d) => d.draft_id === draft?.draft_id)?.decision ?? null;

  return (
    <div className="well" data-testid="comms-well">
      <div className="split split--2">
        <Section label="verified evidence" id="comms-evidence">
          <div className="recess" data-testid="comms-evidence">
            <KV
              rows={[
                ["source", evidence.source],
                ["fault", evidence.fault_code],
                ["evidence", evidence.evidence_ids.join(", ")],
              ]}
            />
            <p className="body" style={{ marginTop: 6 }}>
              {evidence.summary}
            </p>
          </div>
          <div className="row">
            <button type="button" className="key" onClick={() => void generate()} disabled={busy !== null} data-testid="comms-generate">
              draft customer update ({MOD_KEY}+enter)
            </button>
            <label className="check label">
              <input type="checkbox" checked={unverified} onChange={(e) => setUnverified(e.currentTarget.checked)} data-testid="comms-unverified" />
              mark root cause unverified
            </label>
          </div>
          {error ? (
            <div className="alert" role="alert" data-testid="comms-error">
              <strong className="mono">{error.code}</strong>
              <span>{error.message}</span>
            </div>
          ) : null}
        </Section>

        <Section label="audit receipt chain · sha-256 · indexeddb strict" id="comms-ledger" aside={
          <button type="button" className="key key--quiet" onClick={() => void verifyChain()} disabled={busy !== null} data-testid="ledger-verify">
            verify chain
          </button>
        }>
          <p className="mono" data-testid="ledger-status">
            {chain ? `${chain.valid ? "valid" : "broken"} · ${chain.verified}/${chain.total} links · head ${chain.receipts.at(-1)?.receipt_hash.slice(0, 16) ?? "none"}` : "loading"}
          </p>
          <ol className="ledger" data-testid="ledger-list">
            {ledger.map((r) => (
              <li key={r.sequence} className="mono">
                <span className="muted">#{r.sequence}</span>
                <span style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                  {r.action_type} · {r.subject_ref} · {r.receipt_hash.slice(0, 16)}
                </span>
              </li>
            ))}
          </ol>
        </Section>
      </div>

      {draft ? (
        <Section label={`customer email · ${draft.draft_id}`} id="comms-draft" aside={decided ? <Chip status={decided === "approved" ? "pass" : "warn"} testId="comms-decision">{decided}</Chip> : null}>
          <Field label="subject" htmlFor="comms-subject">
            <input
              id="comms-subject"
              className="field"
              value={subject}
              data-testid="comms-subject"
              onInput={(e) => {
                setSubject(e.currentTarget.value);
                persistEditor({ subject: e.currentTarget.value });
              }}
              onChange={() => undefined}
            />
          </Field>
          <Field label="body" htmlFor="comms-body">
            <textarea
              id="comms-body"
              className="field"
              rows={10}
              style={{ whiteSpace: "pre-wrap", fontFamily: "var(--font-body)", fontSize: "13.5px", lineHeight: 1.48 }}
              value={body}
              data-testid="comms-body"
              onInput={(e) => {
                setBody(e.currentTarget.value);
                persistEditor({ body: e.currentTarget.value });
              }}
              onChange={() => undefined}
            />
          </Field>
          <div className="row" aria-live="polite">
            <Chip status={words > WORD_LIMIT ? "block" : "pass"} testId="comms-words">{`${words}/${WORD_LIMIT} words`}</Chip>
            <Chip status={jargon >= 0.95 ? "pass" : "warn"}>{`jargon-free ${(jargon * 100).toFixed(0)}%`}</Chip>
            <Chip status={leaks ? "block" : "pass"}>{`pii leaks ${leaks}`}</Chip>
          </div>
          <div className="recess">
            <KV
              rows={[
                ["escalation", `${draft.escalation.ticket_id} · ${draft.escalation.severity} · ${draft.escalation.owner}`],
                ["title", draft.escalation.title],
                ["repro", draft.escalation.repro_summary],
              ]}
            />
          </div>
          <div className="grid-3">
            <Field label="named approver (required)" htmlFor="comms-approver">
              <input
                id="comms-approver"
                className="field"
                value={approver}
                data-testid="comms-approver"
                autoComplete="off"
                onInput={(e) => {
                  setApprover(e.currentTarget.value);
                  persistEditor({ approver: e.currentTarget.value });
                }}
                onChange={() => undefined}
              />
            </Field>
            <Field label="decision note" htmlFor="comms-note">
              <input id="comms-note" className="field" value={note} autoComplete="off" onInput={(e) => setNote(e.currentTarget.value)} onChange={() => undefined} />
            </Field>
          </div>
          <div className="row">
            <button type="button" className="key" onClick={() => void decide("approve")} disabled={busy !== null || !approver.trim()} data-testid="comms-approve">
              approve and sign receipt
            </button>
            <button type="button" className="key key--quiet" onClick={() => void decide("reject")} disabled={busy !== null || !approver.trim()} data-testid="comms-reject">
              reject
            </button>
          </div>
          {lastReceipt ? (
            <p className="mono" data-testid="comms-receipt" role="status">
              receipt #{lastReceipt.sequence} · {lastReceipt.action_type} · {lastReceipt.receipt_hash}
            </p>
          ) : null}
        </Section>
      ) : null}

      <Section label={`issued drafts · ${issued.length} · persisted in this browser`} id="comms-issued">
        {issued.length ? (
          <ul data-testid="comms-issued" className="mono">
            {issued.map((d) => (
              <li key={d.draft_id} style={{ borderBottom: "1px solid var(--rule)", padding: "3px 0" }}>
                {d.draft_id} · {d.decision ?? "pending"}
                {d.receipt_hash ? ` · receipt ${d.receipt_hash.slice(0, 16)}` : ""}
              </li>
            ))}
          </ul>
        ) : (
          <p className="body muted">No drafts issued for this preset yet.</p>
        )}
      </Section>

      <Section label="draft notes · saved locally" id="comms-notes">
        <textarea
          className="field"
          aria-labelledby="comms-notes"
          rows={3}
          style={{ minHeight: 72, whiteSpace: "pre-wrap", fontFamily: "var(--font-body)" }}
          value={notes}
          data-testid="comms-notes"
          onInput={(e) => setNotes(e.currentTarget.value)}
          onChange={() => undefined}
        />
      </Section>

      <RoiCalculator />
    </div>
  );
}

function RoiCalculator() {
  const { profile, inputs, setInput } = useWorkbench();
  const base = inputs.roi ?? ROI_DEFAULTS[profile.id];
  const [raw, setRaw] = useState<Record<keyof RoiInputs, string>>(() => ({
    tickets: String(base.tickets),
    deflection: String(base.deflection),
    costPerTicket: String(base.costPerTicket),
    seHoursSaved: String(base.seHoursSaved),
    rollouts: String(base.rollouts),
  }));
  const values = useMemo(() => {
    const out = {} as RoiInputs;
    for (const f of ROI_FIELDS) {
      const n = raw[f.key].trim() === "" ? 0 : Number(raw[f.key]);
      out[f.key] = clampRoi(f.key, n);
    }
    return out;
  }, [raw]);
  const result = computeRoi(values);
  const clamped = ROI_FIELDS.filter((f) => raw[f.key].trim() !== "" && Number(raw[f.key]) !== values[f.key]);

  const set = (key: keyof RoiInputs, v: string) => {
    const next = { ...raw, [key]: v };
    setRaw(next);
    const vals = {} as RoiInputs;
    for (const f of ROI_FIELDS) vals[f.key] = clampRoi(f.key, next[f.key].trim() === "" ? 0 : Number(next[f.key]));
    setInput("roi", vals);
    trace("roi", `roi tickets=${vals.tickets} deflection=${vals.deflection}% cost=${vals.costPerTicket}`, JSON.stringify(vals));
  };

  return (
    <Section label={`se roi calculator · ${profile.short_label} preset`} id="roi-label">
      {profile.id === "helpscout-solutions-mcp" ? (
        <p className="honesty" data-testid="roi-emphasis">
          Support deflection is this preset&apos;s business case: every webhook and inbox connector fixed before launch is a ticket the customer never files.
        </p>
      ) : null}
      <div className="grid-3" data-testid="roi-inputs">
        {ROI_FIELDS.map((f) => (
          <div key={f.key} className="fieldset">
            <label className="label" htmlFor={`roi-${f.key}`}>
              {f.label}
            </label>
            <input
              id={`roi-${f.key}`}
              className="field"
              inputMode="decimal"
              autoComplete="off"
              data-testid={`roi-${f.key}`}
              value={raw[f.key]}
              onInput={(e) => set(f.key, e.currentTarget.value)}
              onChange={() => undefined}
            />
            <input
              type="range"
              aria-label={`${f.label} slider`}
              min={ROI_LIMITS[f.key].min}
              max={ROI_LIMITS[f.key].max}
              step={ROI_LIMITS[f.key].step}
              value={values[f.key]}
              onInput={(e) => set(f.key, e.currentTarget.value)}
              onChange={() => undefined}
            />
          </div>
        ))}
      </div>
      <dl className="counters" aria-live="polite" data-testid="roi-results">
        <div>
          <dt className="label">tickets deflected / mo</dt>
          <dd data-testid="roi-deflected">{result.ticketsDeflected.toLocaleString("en-US")}</dd>
        </div>
        <div>
          <dt className="label">monthly savings</dt>
          <dd data-testid="roi-monthly">{money(result.monthlySavings)}</dd>
        </div>
        <div>
          <dt className="label">annual savings</dt>
          <dd data-testid="roi-annual">{money(result.annualSavings)}</dd>
        </div>
        <div>
          <dt className="label">se hours reclaimed / yr</dt>
          <dd data-testid="roi-hours">{result.hoursReclaimed.toLocaleString("en-US")}</dd>
        </div>
      </dl>
      {clamped.length ? (
        <p className="body" role="alert" data-testid="roi-clamped" style={{ color: "var(--warn-ink)", background: "var(--warn-bg)", padding: "4px 8px" }}>
          Out of range input clamped: {clamped.map((f) => `${f.label} → ${values[f.key]}`).join(", ")}.
        </p>
      ) : null}
    </Section>
  );
}
