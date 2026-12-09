import { Dialog } from "@base-ui/react/dialog";
import { ArrowRight, Clock, X } from "lucide-react";
import type { AlertKind, ProfileId, ViewId } from "../lib/types";
import { Button } from "./ui";

export interface TourTarget {
  view: ViewId;
  profile?: ProfileId;
  preload?: { kind: AlertKind; sampleId: string };
  openEvals?: boolean;
}

interface Phase {
  start: number;
  end: number;
  title: string;
  body: string;
  jumps: Array<{ label: string; target: TourTarget }>;
}

const ETHENA: ProfileId = "ethena-compliance-saas";

export const TOUR_PHASES: Phase[] = [
  {
    start: 0,
    end: 20,
    title: "Profile Switch",
    body: "Switch to the Ethena compliance preset. Tenant, alerts, and SAML / SCIM / webhook samples reload in under one second with zero code forks.",
    jumps: [{ label: "Jump to Health Queue", target: { view: "queue", profile: ETHENA } }],
  },
  {
    start: 20,
    end: 45,
    title: "SAML Cert + SCIM 409 Isolation",
    body: "Parse the raw Okta assertion to isolate the expired X.509 signing cert, then reconcile the Workday roster to pin the 409 duplicate external ID.",
    jumps: [
      {
        label: "Jump to Expired SAML Cert",
        target: { view: "inspector", profile: ETHENA, preload: { kind: "saml", sampleId: "saml-eth-cert-expired" } },
      },
      {
        label: "Jump to SCIM 409",
        target: { view: "inspector", profile: ETHENA, preload: { kind: "scim", sampleId: "scim-eth-409" } },
      },
    ],
  },
  {
    start: 45,
    end: 70,
    title: "20-Line Python Repro + ≤150w Email Approval",
    body: "Replay the failing assignment webhook into a scrubbed 20-line urllib repro, then approve the 118-word HR email into the SHA-256 receipt ledger.",
    jumps: [
      {
        label: "Jump to Webhook Repro",
        target: { view: "webhooks", profile: ETHENA, preload: { kind: "webhook", sampleId: "wh-eth-502" } },
      },
      { label: "Jump to Approval Desk", target: { view: "comms", profile: ETHENA } },
    ],
  },
  {
    start: 70,
    end: 90,
    title: "Architecture Graph + 50/50 Evals",
    body: "Walk the interactive pipeline graph stage by stage and close on the 50/50 golden eval gate with a 0.00 PII leak rate.",
    jumps: [
      { label: "Jump to Architecture Graph", target: { view: "architecture" } },
      { label: "Open 50/50 Eval Scorecard", target: { view: "architecture", openEvals: true } },
    ],
  },
];

export function TourDialog({
  open,
  onOpenChange,
  onJump,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onJump: (target: TourTarget) => void;
}) {
  return (
    <Dialog.Root open={open} onOpenChange={(o) => onOpenChange(o)}>
      <Dialog.Portal>
        <Dialog.Backdrop className="dialog-backdrop" />
        <Dialog.Viewport className="dialog-viewport">
          <Dialog.Popup className="dialog-popup glass glass-float p-4 sm:p-6" data-testid="tour-dialog">
            <div className="flex items-start justify-between gap-3">
              <div className="min-w-0">
                <p className="eyebrow">Guided demo · 90 seconds</p>
                <Dialog.Title className="mt-1 text-lg font-semibold tracking-tight text-ink">90s Guided Tour</Dialog.Title>
                <Dialog.Description className="mt-1 text-sm text-ink-2">
                  Four timed phases. Each button jumps straight into the right workspace view with the sample preloaded.
                </Dialog.Description>
              </div>
              <Dialog.Close className="btn btn-ghost shrink-0 px-2">
                <X aria-hidden className="size-4" />
                <span className="sr-only">Close tour</span>
              </Dialog.Close>
            </div>

            <div className="mt-4 flex h-2 gap-0.5 overflow-hidden rounded-full" aria-hidden>
              {TOUR_PHASES.map((p, i) => (
                <span
                  key={p.title}
                  className="h-full rounded-full"
                  style={{
                    flexGrow: p.end - p.start,
                    backgroundColor: i % 2 === 0 ? "var(--accent-primary)" : "var(--accent-text)",
                    opacity: 1 - i * 0.12,
                  }}
                />
              ))}
            </div>

            <ol className="mt-4 grid gap-3">
              {TOUR_PHASES.map((p, i) => (
                <li key={p.title} className="inset p-3 sm:p-4">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="badge badge-accent tabular-nums">
                      <Clock aria-hidden className="size-3.5" />
                      {p.start} to {p.end}s
                    </span>
                    <h3 className="text-sm font-semibold text-ink">
                      <span className="text-muted tabular-nums">{i + 1}. </span>
                      {p.title}
                    </h3>
                  </div>
                  <p className="mt-1.5 text-sm text-ink-2">{p.body}</p>
                  <div className="mt-3 flex flex-wrap gap-2">
                    {p.jumps.map((j) => (
                      <Button
                        key={j.label}
                        variant={j === p.jumps[0] ? "primary" : "secondary"}
                        onClick={() => onJump(j.target)}
                        icon={<ArrowRight aria-hidden className="size-4" />}
                        data-testid={`tour-jump-${i + 1}`}
                      >
                        {j.label}
                      </Button>
                    ))}
                  </div>
                </li>
              ))}
            </ol>
          </Dialog.Popup>
        </Dialog.Viewport>
      </Dialog.Portal>
    </Dialog.Root>
  );
}
