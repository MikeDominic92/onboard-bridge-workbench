import { useMemo, useState } from "react";
import { KeyRound, ScanSearch, Users, Webhook } from "lucide-react";
import { useWorkbench } from "../state";
import type { AlertKind, Status } from "../lib/types";
import { ROI_CARDS } from "../lib/roi";
import { Button, EmptyState, Segmented, StatusBadge, cx, formatSeconds } from "../components/ui";

type Filter = "all" | AlertKind;

const KIND_META: Record<AlertKind, { label: string; Icon: typeof KeyRound }> = {
  saml: { label: "SAML", Icon: KeyRound },
  scim: { label: "SCIM", Icon: Users },
  webhook: { label: "Webhook", Icon: Webhook },
};

const TONE_TEXT: Record<Status, string> = { pass: "text-pass", warn: "text-warn", block: "text-block" };

function rateTone(pct: number | null): Status | null {
  if (pct === null) return null;
  return pct >= 95 ? "pass" : pct >= 90 ? "warn" : "block";
}

export function QueueView() {
  const { profile, tenant, events, inspectTrace } = useWorkbench();
  const [filter, setFilter] = useState<Filter>("all");
  const alerts = useMemo(() => events?.events ?? [], [events]);
  const visible = filter === "all" ? alerts : alerts.filter((a) => a.kind === filter);
  const count = (k: Filter) => (k === "all" ? alerts.length : alerts.filter((a) => a.kind === k).length);
  const healthTone: Status = tenant.health_score >= 80 ? "pass" : tenant.health_score >= 60 ? "warn" : "block";

  // Modeled integration rates (synthetic seed). Each keeps its impact note as tooltip metadata.
  const rates = ROI_CARDS.map((card) => {
    const hit = profile.roi.find((r) => r.label === card.label);
    const pct = hit ? Number.parseFloat(hit.value) : NaN;
    return { ...card, pct: Number.isFinite(pct) ? pct : null };
  });
  const [saml, scim, webhook] = rates;

  return (
    <div className="grid gap-4">
      <section aria-labelledby="tenant-heading" className="grid gap-1.5">
        <h1 id="tenant-heading" className="sr-only">
          Tenant health ledger for {tenant.name}
        </h1>
        <dl className="ledger-strip" data-testid="tenant-ledger">
          <div className="ledger-cell ledger-cell-wide">
            <dt className="ledger-label">Tenant</dt>
            <dd className="ledger-value text-[0.9375rem]" data-testid="tenant-name" title={tenant.name}>
              {tenant.name}
            </dd>
            <dd className="ledger-meta mono" data-testid="tenant-domain">
              {tenant.domain}
            </dd>
          </div>
          <div className="ledger-cell ledger-cell-wide">
            <dt className="ledger-label">IdP / HRIS stack</dt>
            <dd className="ledger-value text-[0.9375rem]" title={`${tenant.idp} / ${tenant.hris}`}>
              {tenant.idp} <span className="font-normal text-muted">/</span> {tenant.hris}
            </dd>
            <dd className="ledger-meta" title={tenant.stage}>
              {tenant.stage}
            </dd>
          </div>
          <div className="ledger-cell">
            <dt className="ledger-label">Health score</dt>
            <dd className={cx("ledger-value", TONE_TEXT[healthTone])} data-testid="health-score">
              {tenant.health_score}
              <span className="text-xs font-medium text-muted">/100</span>
            </dd>
            <dd className="ledger-meta">{healthTone === "pass" ? "On track" : healthTone === "warn" ? "At risk" : "Blocked"}</dd>
          </div>
          {[saml, scim, webhook].map((r) =>
            r ? (
              <div key={r.key} className="ledger-cell" title={r.detail}>
                <dt className="ledger-label">{r.label === "SCIM sync rate" ? "SCIM sync" : r.label.replace(/^./, (c) => c.toUpperCase())}</dt>
                <dd className={cx("ledger-value", rateTone(r.pct) ? TONE_TEXT[rateTone(r.pct) as Status] : "text-muted")}>
                  {r.pct === null ? "n/a" : `${r.pct.toFixed(1)}%`}
                </dd>
                <dd className="ledger-meta">Modeled, 30 days</dd>
              </div>
            ) : null,
          )}
          <div className="ledger-cell">
            <dt className="ledger-label">Open blockers</dt>
            <dd className={cx("ledger-value", tenant.open_blockers ? "text-block" : "text-pass")} data-testid="open-blockers">
              {tenant.open_blockers}
            </dd>
            <dd className="ledger-meta">{tenant.open_blockers ? "Needs action" : "Clear"}</dd>
          </div>
          <div className="ledger-cell">
            <dt className="ledger-label">SHA-256 receipts</dt>
            <dd className="ledger-value mono text-accent-text">{tenant.receipt_count}</dd>
            <dd className="ledger-meta">Hash chained</dd>
          </div>
        </dl>
        <p className="text-xs text-muted">
          SAML, SCIM and webhook rates are modeled from synthetic seed <span className="mono">20261207</span>. Hover a rate for its impact note.
        </p>
      </section>

      <section className="panel" aria-labelledby="queue-heading">
        <header className="panel-head">
          <div className="min-w-0">
            <h2 id="queue-heading" className="panel-title">
              Integration alert queue
            </h2>
            <p className="panel-sub">
              {profile.primary_workflow} Avg triage{" "}
              <span className="mono font-medium text-ink-2" data-testid="avg-triage-latency">
                {formatSeconds(tenant.avg_triage_latency_s ?? 0)}
              </span>
            </p>
          </div>
          <Segmented<Filter>
            label="Filter alerts by channel"
            className="max-sm:grid max-sm:w-full max-sm:grid-cols-4"
            value={filter}
            onChange={setFilter}
            options={(["all", "saml", "scim", "webhook"] as const).map((k) => ({
              value: k,
              label: k === "all" ? "All" : KIND_META[k].label,
              count: count(k),
              testId: `filter-${k}`,
            }))}
          />
        </header>
        {events === null ? (
          <p className="panel-body text-sm text-ink-2" role="status">
            Loading alerts…
          </p>
        ) : visible.length === 0 ? (
          <div className="panel-body">
            <EmptyState icon={<ScanSearch className="size-6" />} title="No alerts on this channel" />
          </div>
        ) : (
          <div className="min-w-0 overflow-x-auto">
            <table className="data-table stack-table" data-testid="alert-list">
              <thead>
                <tr>
                  <th scope="col" className="w-[6.5rem]">Severity</th>
                  <th scope="col" className="w-[7rem]">Channel</th>
                  <th scope="col" className="w-[13rem]">Code</th>
                  <th scope="col">Issue &amp; impact</th>
                  <th scope="col" className="w-[7.5rem]">Detected UTC</th>
                  <th scope="col" className="w-[9rem]">
                    <span className="sr-only">Action</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {visible.map((a) => {
                  const { Icon, label } = KIND_META[a.kind];
                  return (
                    <tr key={a.id} data-testid="alert-row" data-kind={a.kind}>
                      <td data-cell="severity">
                        <StatusBadge status={a.severity} />
                      </td>
                      <td data-cell="channel">
                        <span className="inline-flex items-center gap-1.5 font-medium text-ink-2">
                          <Icon aria-hidden className="size-3.5 text-muted" />
                          {label}
                        </span>
                      </td>
                      <td data-cell="code">
                        <span className="mono text-xs font-medium text-ink [overflow-wrap:anywhere]">{a.fault_code}</span>
                        <span className="mono block text-[0.6875rem] text-muted">{a.id}</span>
                      </td>
                      <td data-cell="issue" className="min-w-0">
                        <p className="font-semibold text-ink">{a.title}</p>
                        <p className="mt-0.5 text-[0.8125rem] text-ink-2">{a.detail}</p>
                      </td>
                      <td data-cell="detected" className="mono text-xs whitespace-nowrap text-ink-2">
                        {a.detected_at.slice(11, 19)}
                        {a.triage_latency_s === null ? null : (
                          <span className="block text-[0.6875rem] text-muted max-[899.98px]:hidden">
                            triaged {formatSeconds(a.triage_latency_s)}
                          </span>
                        )}
                      </td>
                      <td data-cell="action" className="text-right">
                        <Button
                          variant="secondary"
                          icon={<ScanSearch aria-hidden className="size-4" />}
                          onClick={() => inspectTrace(a.kind, a.sample_id)}
                          data-testid={`inspect-${a.sample_id}`}
                          className="max-[899.98px]:w-full"
                        >
                          Inspect Trace
                          <span className="sr-only">: {a.title}</span>
                        </Button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
