import { useMemo, useState } from "react";
import { Building2, Fingerprint, KeyRound, ScanSearch, TrendingUp, Users, Webhook } from "lucide-react";
import { useWorkbench } from "../state";
import type { AlertKind } from "../lib/types";
import { Button, Card, CardHeader, EmptyState, Kpi, Segmented, StatusBadge, formatSeconds } from "../components/ui";

type Filter = "all" | AlertKind;

const KIND_META: Record<AlertKind, { label: string; Icon: typeof KeyRound }> = {
  saml: { label: "SAML", Icon: KeyRound },
  scim: { label: "SCIM", Icon: Users },
  webhook: { label: "Webhook", Icon: Webhook },
};

export function QueueView() {
  const { profile, tenant, events, inspectTrace } = useWorkbench();
  const [filter, setFilter] = useState<Filter>("all");
  const alerts = useMemo(() => events?.events ?? [], [events]);
  const visible = filter === "all" ? alerts : alerts.filter((a) => a.kind === filter);
  const count = (k: Filter) => (k === "all" ? alerts.length : alerts.filter((a) => a.kind === k).length);
  const healthTone = tenant.health_score >= 80 ? "pass" : tenant.health_score >= 60 ? "warn" : "block";

  return (
    <div className="grid gap-4">
      <Card className="p-4 sm:p-5" aria-labelledby="tenant-heading">
        <div className="grid gap-5 lg:grid-cols-[minmax(0,1fr)_auto] lg:items-center">
          <div className="min-w-0">
            <p className="eyebrow whitespace-nowrap" title={`${profile.short_label} preset · ${profile.archetype}`}>
              Active tenant · {profile.short_label}
            </p>
            <h1 id="tenant-heading" className="mt-1 flex min-w-0 items-start gap-2 text-2xl font-semibold tracking-tight text-ink">
              <Building2 aria-hidden className="mt-1 size-6 shrink-0 text-accent-text" />
              <span className="min-w-0 break-words" style={{ textWrap: "balance" }} data-testid="tenant-name">
                {tenant.name}
              </span>
            </h1>
            <p className="mono mt-1 truncate text-sm text-ink-2" data-testid="tenant-domain">
              {tenant.domain}
            </p>
            <div className="mt-3 flex flex-wrap gap-2">
              <span className="badge badge-neutral">
                <Fingerprint aria-hidden className="size-3.5" /> IdP · {tenant.idp}
              </span>
              <span className="badge badge-neutral">
                <Users aria-hidden className="size-3.5" /> HRIS · {tenant.hris}
              </span>
              <span className="badge badge-accent">{tenant.stage}</span>
            </div>
          </div>
          <dl className="grid grid-cols-2 gap-x-6 gap-y-4 sm:grid-cols-4 lg:min-w-[34rem]">
            <Kpi label="Health score" value={`${tenant.health_score}/100`} tone={healthTone} size="lg" />
            <Kpi label="Open blockers" value={tenant.open_blockers} tone={tenant.open_blockers ? "block" : "pass"} size="lg" />
            <Kpi
              label="Avg triage latency"
              value={<span className="tabular-nums" data-testid="avg-triage-latency">{formatSeconds(tenant.avg_triage_latency_s ?? 0)}</span>}
              size="lg"
            />
            <Kpi label="SHA-256 receipts" value={tenant.receipt_count} tone="accent" size="lg" />
          </dl>
        </div>
      </Card>

      <section aria-labelledby="roi-heading" className="grid gap-2">
        <h2 id="roi-heading" className="eyebrow flex items-center gap-1.5">
          <TrendingUp aria-hidden className="size-3.5" /> Modeled ROI for {profile.short_label} · synthetic seed
        </h2>
        <ul className="grid gap-3 sm:grid-cols-3">
          {profile.roi.map((r) => (
            <li key={r.label} className="card surface-matte p-4">
              <p className="text-xs font-medium text-muted">{r.label}</p>
              <p className="kpi mt-1 text-lg font-semibold text-ink">{r.value}</p>
              <p className="mt-1 text-sm text-ink-2">{r.detail}</p>
            </li>
          ))}
        </ul>
      </section>

      <Card className="p-4 sm:p-5" aria-labelledby="queue-heading">
        <CardHeader
          id="queue-heading"
          eyebrow="Onboarding health queue"
          title="Integration alerts"
          description={profile.primary_workflow}
          actionsClassName="w-full sm:w-auto"
          actions={
            <Segmented<Filter>
              label="Filter alerts by type"
              className="grid w-full grid-cols-2 sm:inline-flex sm:w-auto"
              value={filter}
              onChange={setFilter}
              options={(["all", "saml", "scim", "webhook"] as const).map((k) => ({
                value: k,
                label: `${k === "all" ? "All" : KIND_META[k].label} ${count(k)}`,
              }))}
            />
          }
        />
        {events === null ? (
          <p className="mt-4 text-sm text-ink-2" role="status">
            Loading alerts…
          </p>
        ) : visible.length === 0 ? (
          <div className="mt-4">
            <EmptyState icon={<ScanSearch className="size-6" />} title="No alerts for this filter" />
          </div>
        ) : (
          <ul className="mt-4 grid gap-2" data-testid="alert-list">
            {visible.map((a) => {
              const { Icon, label } = KIND_META[a.kind];
              return (
                <li
                  key={a.id}
                  className="inset grid gap-3 p-3 sm:grid-cols-[minmax(0,1fr)_auto] sm:items-center sm:p-3.5"
                  data-testid="alert-row"
                  data-kind={a.kind}
                >
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <StatusBadge status={a.severity} />
                      <span className="badge badge-neutral">
                        <Icon aria-hidden className="size-3.5" /> {label}
                      </span>
                      <span className="mono text-xs text-muted">{a.fault_code}</span>
                    </div>
                    <p className="mt-1.5 text-sm font-semibold text-ink">{a.title}</p>
                    <p className="mt-0.5 text-sm text-ink-2">{a.detail}</p>
                    <p className="mt-1 text-xs text-muted tabular-nums">
                      {a.id} · detected {a.detected_at.slice(11, 19)} UTC{a.triage_latency_s === null ? "" : ` · triaged in ${formatSeconds(a.triage_latency_s)}`}
                    </p>
                  </div>
                  <Button
                    variant="secondary"
                    icon={<ScanSearch aria-hidden className="size-4" />}
                    onClick={() => inspectTrace(a.kind, a.sample_id)}
                    data-testid={`inspect-${a.sample_id}`}
                  >
                    Inspect Trace
                    <span className="sr-only">: {a.title}</span>
                  </Button>
                </li>
              );
            })}
          </ul>
        )}
      </Card>
    </div>
  );
}
