import { useState } from "react";
import { BadgeCheck, FileWarning, Link2, Lock, Mail, PenLine, ShieldCheck, Ticket, UserCheck, XCircle } from "lucide-react";
import { useWorkbench } from "../state";
import { api } from "../lib/api";
import { countWords, jargonFreeScore, WORD_LIMIT } from "../lib/comms";
import { countPiiLeaks } from "../lib/redact";
import { errorMessage, type ErrorInfo } from "../hooks";
import type { CommsApproveResult, CommsDraftResult } from "../lib/types";
import { canonicalJson, sha256Hex } from "../lib/crypto";
import { ledgerCurl, ledgerPythonRepro } from "../lib/fieldOutputs";
import { useRunShortcut } from "../lib/hotkeys";
import { Button, EmptyState, ErrorNote, Field, Hash, Panel, RunHint, StatusBadge, cx } from "../components/ui";
import { FieldOutputs } from "../components/FieldOutputs";

const SEVERITY_TONE = { P1: "block", P2: "warn", P3: "pass" } as const;

export function CommsView() {
  const { mode, profile, evidence, receipts, refreshLedger, refreshEvents, notify } = useWorkbench();
  const [unverified, setUnverified] = useState(false);
  const [draft, setDraft] = useState<CommsDraftResult | null>(null);
  const [subject, setSubject] = useState("");
  const [body, setBody] = useState("");
  const [draftError, setDraftError] = useState<ErrorInfo | null>(null);
  const [drafting, setDrafting] = useState(false);
  const [approver, setApprover] = useState("");
  const [note, setNote] = useState("");
  const [deciding, setDeciding] = useState<"approve" | "reject" | null>(null);
  const [decision, setDecision] = useState<CommsApproveResult | null>(null);
  const [decisionError, setDecisionError] = useState<ErrorInfo | null>(null);
  const [verifying, setVerifying] = useState(false);
  const [verifiedAt, setVerifiedAt] = useState<string | null>(null);

  const words = countWords(body);
  const overLimit = words > WORD_LIMIT;
  const jargon = jargonFreeScore(body);
  const leaks = countPiiLeaks(`${subject}\n${body}`);

  async function generate() {
    setDrafting(true);
    setDraftError(null);
    setDecision(null);
    setDecisionError(null);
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
    } catch (e) {
      setDraft(null);
      const info = errorMessage(e);
      setDraftError(info);
      if (info.code === "UNVERIFIED_ROOT_CAUSE") notify("Guardrail returned HTTP 422: unverified root cause blocked.", "block");
    } finally {
      setDrafting(false);
    }
  }

  async function decide(kind: "approve" | "reject") {
    if (!draft) return;
    setDeciding(kind);
    setDecisionError(null);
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
      setDecision(res);
      await Promise.all([refreshLedger(), refreshEvents()]);
      notify(
        `${kind === "approve" ? "Approved" : "Rejected"} by ${approver.trim()}. Receipt #${res.receipt.sequence} signed (SHA-256).`,
        kind === "approve" ? "pass" : "warn",
      );
    } catch (e) {
      setDecisionError(errorMessage(e));
    } finally {
      setDeciding(null);
    }
  }

  async function verifyChain() {
    setVerifying(true);
    try {
      const res = await refreshLedger();
      setVerifiedAt(new Date().toLocaleTimeString("en-US", { hour12: false }));
      if (res) notify(res.valid ? `Chain valid: ${res.verified}/${res.total} links verified.` : `Chain broken at receipt #${res.broken_at}.`, res.valid ? "pass" : "block");
    } catch (e) {
      notify(`Chain verification failed: ${errorMessage(e).message}`, "block");
    } finally {
      setVerifying(false);
    }
  }

  const decided = decision !== null;
  const chain = receipts;
  const ledger = chain ? [...chain.receipts].reverse() : [];
  const apiMode = mode === "live" ? "live" : "standalone";
  const origin = typeof window === "undefined" ? "" : window.location.origin;

  // Cmd/Ctrl+Enter: draft first, then re-verify the chain once a draft exists.
  useRunShortcut("comms", true, () => {
    if (!draft && !drafting) void generate();
    else if (!verifying) void verifyChain();
  });

  async function ledgerFile() {
    const body = {
      receipt_type: "onboardbridge.ledger.v1",
      profile: profile.id,
      exported_at: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
      decision: decision ? { status: decision.status, receipt: decision.receipt } : null,
      chain: chain ? { valid: chain.valid, verified: chain.verified, total: chain.total, broken_at: chain.broken_at } : null,
      receipts: chain?.receipts ?? [],
    };
    const export_sha256 = await sha256Hex(canonicalJson(body));
    return { name: "audit-ledger.json", text: JSON.stringify({ ...body, export_sha256 }, null, 2) + "\n", type: "application/json" };
  }

  return (
    <div className="grid gap-5">
      <div className="min-w-0">
        <h1 className="text-lg font-semibold text-ink">Customer Updates</h1>
        <p className="text-xs text-muted">A short plain-English customer email, an engineering escalation, a required human sign-off, and a tamper-proof audit log (SHA-256).</p>
      </div>

      <Panel
          id="evidence-heading"
          sub={`Verified evidence, source ${evidence.source}`}
          title="Attached evidence and fault context"
          actions={
            <>
              <Button
                variant="secondary"
                aria-pressed={unverified}
                onClick={() => setUnverified((v) => !v)}
                icon={<FileWarning aria-hidden className="size-4" />}
                className="max-w-full whitespace-normal text-center"
                data-testid="toggle-unverified"
              >
                Test Unverified Root Cause Block
              </Button>
              <Button
                variant="primary"
                busy={drafting}
                disabled={drafting}
                onClick={() => void generate()}
                icon={<PenLine aria-hidden className="size-4" />}
                className="max-w-full whitespace-normal text-center"
                data-testid="generate-draft"
              >
                Generate Draft &amp; Escalation
                <RunHint />
              </Button>
            </>
          }
        >
        <div className="flex flex-wrap items-center gap-2">
          {evidence.evidence_ids.map((id) => (
            <span key={id} className="badge badge-accent mono" data-testid="evidence-id">
              <Link2 aria-hidden className="size-3.5" />
              {id}
            </span>
          ))}
          <span className="badge badge-neutral mono">{evidence.fault_code}</span>
        </div>
        <p className="mt-2 text-[0.8125rem] text-ink-2">{evidence.summary}</p>
        {unverified ? (
          <p className="mt-2 text-sm text-warn" data-testid="unverified-armed">
            Guardrail demo armed: the next draft request sends <span className="mono">root_cause_verified=false</span> and must be rejected with HTTP 422.
          </p>
        ) : null}
        {draftError ? (
          <div className="mt-3" data-testid="draft-error">
            <ErrorNote title={`${draftError.title} · Policy guardrail`} code={draftError.code}>
              {draftError.message}
            </ErrorNote>
          </div>
        ) : null}
      </Panel>

      {draft ? (
        <div className="grid gap-4 lg:grid-cols-2">
          <Panel
              id="email-heading"
              sub="For HR and Legal readers"
              title={
                <span className="inline-flex items-center gap-2">
                  <Mail aria-hidden className="size-4 text-muted" /> Plain-English customer email
                </span>
              }
            >
            <div className="grid gap-3">
              <Field label="Subject" htmlFor="email-subject">
                <input id="email-subject" className="control" value={subject} onChange={(e) => setSubject(e.target.value)} />
              </Field>
              <Field label="Body" htmlFor="email-body">
                <textarea
                  id="email-body"
                  className="control font-ui text-sm leading-relaxed"
                  rows={15}
                  value={body}
                  onChange={(e) => setBody(e.target.value)}
                  data-testid="email-body"
                />
              </Field>
              <dl className="ledger-strip !grid-cols-3">
                <div className="ledger-cell !col-auto !px-2.5 !py-2">
                  <dt className="ledger-label">Word count</dt>
                  <dd className={cx("ledger-value text-sm", overLimit ? "text-block" : "text-pass")} data-testid="word-count" aria-live="polite">
                    {words} / {WORD_LIMIT} words
                  </dd>
                </div>
                <div className="ledger-cell !col-auto !px-2.5 !py-2">
                  <dt className="ledger-label">Jargon-free score</dt>
                  <dd className={cx("ledger-value text-sm", jargon >= 0.95 ? "text-pass" : "text-warn")}>{jargon.toFixed(2)}</dd>
                </div>
                <div className="ledger-cell !col-auto !px-2.5 !py-2">
                  <dt className="ledger-label">PII leaks</dt>
                  <dd className={cx("ledger-value text-sm", leaks ? "text-block" : "text-pass")}>{leaks}</dd>
                </div>
              </dl>
              {overLimit ? (
                <p className="text-sm text-block" role="alert">
                  Over the {WORD_LIMIT}-word limit. Approval will be blocked by policy until the email is shortened.
                </p>
              ) : null}
              <FieldOutputs prefix="comms" update={() => `Subject: ${subject}\n\n${body}\n`} />
            </div>
          </Panel>

          <Panel
              id="esc-heading"
              sub="For engineering"
              title={
                <span className="inline-flex items-center gap-2">
                  <Ticket aria-hidden className="size-4 text-muted" /> Structured escalation ticket
                </span>
              }
              actions={<StatusBadge status={SEVERITY_TONE[draft.escalation.severity]} label={draft.escalation.severity} />}
            >
            <dl className="grid gap-3 text-sm" data-testid="escalation">
              <div className="grid gap-3 sm:grid-cols-2">
                <div className="min-w-0">
                  <dt className="text-xs font-semibold text-muted">Ticket</dt>
                  <dd className="mono mt-0.5 text-ink">{draft.escalation.ticket_id}</dd>
                </div>
                <div className="min-w-0">
                  <dt className="text-xs font-semibold text-muted">Owner</dt>
                  <dd className="mt-0.5 text-ink">{draft.escalation.owner}</dd>
                </div>
              </div>
              <div>
                <dt className="text-xs font-semibold text-muted">Title</dt>
                <dd className="mt-0.5 font-medium text-ink">{draft.escalation.title}</dd>
              </div>
              <div>
                <dt className="text-xs font-semibold text-muted">Fault code · evidence</dt>
                <dd className="mt-1 flex flex-wrap gap-1.5">
                  <span className="badge badge-neutral mono">{draft.escalation.fault_code}</span>
                  {draft.escalation.evidence_ids.map((id) => (
                    <span key={id} className="badge badge-accent mono">
                      {id}
                    </span>
                  ))}
                </dd>
              </div>
              <div>
                <dt className="text-xs font-semibold text-muted">Customer impact</dt>
                <dd className="mt-0.5 text-ink-2">{draft.escalation.customer_impact}</dd>
              </div>
              <div>
                <dt className="text-xs font-semibold text-muted">Repro summary</dt>
                <dd className="mono mt-1 rounded-m border border-line bg-inset p-2.5 text-xs text-ink [overflow-wrap:anywhere]">
                  {draft.escalation.repro_summary}
                </dd>
              </div>
              <div>
                <dt className="text-xs font-semibold text-muted">Verification checklist</dt>
                <dd>
                  <ul className="mt-1 grid gap-1.5">
                    {draft.escalation.verification_checklist.map((c) => (
                      <li key={c} className="flex items-start gap-2 text-ink-2">
                        <BadgeCheck aria-hidden className="mt-0.5 size-4 shrink-0 text-muted" />
                        {c}
                      </li>
                    ))}
                  </ul>
                </dd>
              </div>
            </dl>
          </Panel>
        </div>
      ) : (
        <div className="panel">
          <div className="panel-body">
            <EmptyState icon={<Mail className="size-6" />} title="No draft yet">
              Generate a draft from the attached evidence. The email and escalation cite only verified evidence IDs.
            </EmptyState>
          </div>
        </div>
      )}

      <Panel
          id="gate-heading"
          sub="Nothing leaves OnboardBridge until a named human approves it. Every decision writes a SHA-256 hash-chained receipt."
          title={
            <span className="inline-flex items-center gap-2">
              <Lock aria-hidden className="size-4 text-muted" /> Mandatory human approval gate
            </span>
          }
        >
        <div className="grid gap-3 md:grid-cols-[minmax(0,1fr)_minmax(0,2fr)]">
          <Field label="Approver name" htmlFor="approver" hint="Your name or role, for example Onboarding Lead.">
            <input
              id="approver"
              className="control"
              value={approver}
              onChange={(e) => setApprover(e.target.value)}
              autoComplete="off"
              data-testid="approver"
            />
          </Field>
          <Field label="Approval note" htmlFor="approval-note" hint="What you checked before signing.">
            <input
              id="approval-note"
              className="control"
              value={note}
              onChange={(e) => setNote(e.target.value)}
              autoComplete="off"
            />
          </Field>
        </div>
        <div className="mt-3 flex flex-wrap items-center gap-2">
          <Button
            variant="primary"
            busy={deciding === "approve"}
            disabled={!draft || !approver.trim() || deciding !== null || decided}
            onClick={() => void decide("approve")}
            icon={<UserCheck aria-hidden className="size-4" />}
            className="max-w-full whitespace-normal text-center"
            data-testid="approve"
          >
            Approve &amp; Sign SHA-256 Receipt
          </Button>
          <Button
            variant="danger"
            busy={deciding === "reject"}
            disabled={!draft || !approver.trim() || deciding !== null || decided}
            onClick={() => void decide("reject")}
            icon={<XCircle aria-hidden className="size-4" />}
            className="max-w-full whitespace-normal text-center"
            data-testid="reject"
          >
            Reject Draft
          </Button>
          {!draft ? <p className="text-xs text-muted">Generate a draft first.</p> : !approver.trim() ? <p className="text-xs text-muted">Enter an approver name to enable signing.</p> : null}
        </div>
        <div aria-live="polite">
          {decisionError ? (
            <div className="mt-3" data-testid="decision-error">
              <ErrorNote title={`${decisionError.title} · Approval blocked`} code={decisionError.code}>
                {decisionError.message}
              </ErrorNote>
            </div>
          ) : null}
          {decision ? (
            <div className="inset mt-3 grid gap-1 p-3" data-testid="decision-receipt">
              <p className="flex flex-wrap items-center gap-2 text-sm font-semibold text-ink">
                <StatusBadge status={decision.status === "approved" ? "pass" : "warn"} label={decision.status === "approved" ? "Approved" : "Rejected"} />
                Receipt <span className="tabular-nums">#{decision.receipt.sequence}</span> signed by {decision.receipt.actor}
              </p>
              <p className="hash text-ink-2">receipt_hash {decision.receipt.receipt_hash}</p>
              <p className="text-xs text-muted">Logged only. No email was sent. Copy the approved text into your outbound channel.</p>
            </div>
          ) : null}
        </div>
      </Panel>

      <Panel
          id="ledger-heading"
          sub="Tamper-evident audit trail, newest first"
          title="SHA-256 audit receipt ledger"
          bodyClassName="grid gap-3"
          actions={
            <>
              {chain ? (
                <span className={`badge ${chain.valid ? "badge-pass" : "badge-block"} tabular-nums`} data-testid="chain-status">
                  <ShieldCheck aria-hidden className="size-3.5" />
                  {chain.valid ? `Chain Valid: ${chain.verified}/${chain.total} links verified` : `Chain broken at #${chain.broken_at}`}
                </span>
              ) : null}
              <Button
                variant="secondary"
                busy={verifying}
                disabled={verifying}
                onClick={() => void verifyChain()}
                icon={<ShieldCheck aria-hidden className="size-4" />}
                className="max-w-full whitespace-normal text-center"
                data-testid="verify-chain"
              >
                Verify Receipt Chain
              </Button>
            </>
          }
        >
        {verifiedAt ? <p className="text-xs text-muted tabular-nums">Recomputed every link from genesis at {verifiedAt}.</p> : null}
        <div className="max-h-[26rem] min-w-0 overflow-auto rounded-m border border-line">
          <table className="data-table min-w-[46rem]" data-testid="ledger">
            <thead>
              <tr>
                <th scope="col">Seq</th>
                <th scope="col">Action</th>
                <th scope="col">Actor</th>
                <th scope="col">Subject</th>
                <th scope="col">prev_hash → receipt_hash</th>
              </tr>
            </thead>
            <tbody>
              {ledger.map((r) => (
                <tr
                  key={r.sequence}
                  className={cx(decision?.receipt.sequence === r.sequence && "bg-accent-soft")}
                  data-testid="ledger-row"
                >
                  <td className="mono font-semibold text-ink">#{r.sequence}</td>
                  <td>
                    <span
                      className={`badge ${r.action_type === "DRAFT_APPROVED" ? "badge-pass" : r.action_type === "DRAFT_REJECTED" ? "badge-warn" : "badge-neutral"} mono`}
                    >
                      {r.action_type}
                    </span>
                  </td>
                  <td className="text-ink-2">{r.actor}</td>
                  <td className="mono text-xs text-ink-2">{r.subject_ref}</td>
                  <td className="whitespace-nowrap">
                    <Hash value={r.prev_hash} chars={8} /> <span className="text-muted" aria-hidden>→</span>{" "}
                    <span className="hash font-medium text-ink" title={r.receipt_hash}>
                      {r.receipt_hash.slice(0, 12)}…{r.receipt_hash.slice(-4)}
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <FieldOutputs
          prefix="ledger"
          python={() => ledgerPythonRepro(apiMode, origin)}
          curl={() => ledgerCurl(apiMode, origin)}
          update={draft ? () => `Subject: ${subject}\n\n${body}\n` : undefined}
          receipt={ledgerFile}
        />
      </Panel>
    </div>
  );
}
