import { useEffect } from "react";
import { CircleAlert, CircleCheck, CircleX, Info, X } from "lucide-react";
import type { ToastTone } from "../state";

export interface ToastMessage {
  id: number;
  message: string;
  tone: ToastTone;
}

const ICONS = { pass: CircleCheck, warn: CircleAlert, block: CircleX, info: Info } as const;
const TONE_CLASS = { pass: "text-pass", warn: "text-warn", block: "text-block", info: "text-accent-text" } as const;

export function Toast({ toast, onDismiss }: { toast: ToastMessage | null; onDismiss: () => void }) {
  useEffect(() => {
    if (!toast) return;
    const t = setTimeout(onDismiss, 4200);
    return () => clearTimeout(t);
  }, [toast, onDismiss]);

  const Icon = toast ? ICONS[toast.tone] : Info;
  return (
    <div
      role="status"
      aria-live="polite"
      className="pointer-events-none fixed inset-x-3 bottom-3 z-40 flex justify-center sm:inset-x-auto sm:right-6 sm:bottom-6"
    >
      {toast ? (
        <div key={toast.id} className="toast glass glass-float glass-rim pointer-events-auto flex max-w-md items-center gap-3 py-1 pr-1 pl-3.5" data-testid="toast">
          <Icon aria-hidden className={`size-4 shrink-0 ${TONE_CLASS[toast.tone]}`} />
          <p className="min-w-0 py-2 text-sm text-ink">{toast.message}</p>
          <button type="button" className="btn btn-ghost shrink-0 px-2" onClick={onDismiss}>
            <X aria-hidden className="size-4" />
            <span className="sr-only">Dismiss notification</span>
          </button>
        </div>
      ) : null}
    </div>
  );
}
