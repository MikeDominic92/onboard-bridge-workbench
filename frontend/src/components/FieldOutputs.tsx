import type { ReactNode } from "react";
import { FileCode2, Mail, SquareTerminal } from "lucide-react";
import { CopyButton, DownloadButton } from "./ui";

type Out = () => string | Promise<string>;

/** The four one-click SE field outputs, in a fixed order across every diagnostic view. */
export function FieldOutputs({
  prefix,
  python,
  curl,
  update,
  receipt,
  children,
}: {
  prefix: string;
  python?: Out;
  curl?: Out;
  update?: Out;
  receipt?: () => Promise<{ name: string; text: string; type: string }>;
  children?: ReactNode;
}) {
  return (
    <div className="grid gap-2 border-t border-line pt-3" data-testid={`${prefix}-outputs`}>
      <p className="text-xs font-medium text-muted">Field outputs (scrubbed, secrets read from env vars)</p>
      <div className="flex flex-wrap gap-2 max-sm:grid max-sm:grid-cols-1">
        {python ? <CopyButton label="Copy Python Repro" text={python} testId={`${prefix}-copy-python`} icon={<FileCode2 aria-hidden className="size-4" />} /> : null}
        {curl ? <CopyButton label="Copy cURL Command" text={curl} testId={`${prefix}-copy-curl`} icon={<SquareTerminal aria-hidden className="size-4" />} /> : null}
        {update ? <CopyButton label="Copy Customer Update" text={update} testId={`${prefix}-copy-update`} icon={<Mail aria-hidden className="size-4" />} /> : null}
        {receipt ? <DownloadButton label="Download Audit Receipt JSON" file={receipt} testId={`${prefix}-download-receipt`} /> : null}
        {children}
      </div>
    </div>
  );
}
