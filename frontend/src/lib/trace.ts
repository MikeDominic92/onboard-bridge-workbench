// Live execution trace for the bottom drawer. Every engine call (SAML parse, X.509 decode,
// WebCrypto HMAC verify, SCIM classify, HRIS CSV diff, receipt signature, persistence write)
// appends one line with a UTC timestamp and the SHA-256 digest of its input bytes.

import { useSyncExternalStore } from "react";

export type TraceChannel = "saml" | "x509" | "hmac" | "scim" | "hris" | "receipt" | "store" | "roi" | "boot";

export interface TraceEntry {
  seq: number;
  at: string;
  channel: TraceChannel;
  message: string;
  digest: string | null;
}

const MAX_ENTRIES = 200;
let entries: TraceEntry[] = [];
let seq = 0;
const listeners = new Set<() => void>();

function emit(): void {
  for (const l of listeners) l();
}

async function digestOf(input: string | Uint8Array): Promise<string> {
  const bytes = typeof input === "string" ? new TextEncoder().encode(input) : input;
  const buf = await crypto.subtle.digest("SHA-256", bytes as BufferSource);
  let hex = "";
  for (const b of new Uint8Array(buf)) hex += b.toString(16).padStart(2, "0");
  return hex;
}

/** Append a trace line. The digest is computed asynchronously so callers never block on it. */
export function trace(channel: TraceChannel, message: string, input?: string | Uint8Array): void {
  const entry: TraceEntry = {
    seq: ++seq,
    at: new Date().toISOString().slice(11, 23),
    channel,
    message,
    digest: null,
  };
  entries = [...entries.slice(-(MAX_ENTRIES - 1)), entry];
  emit();
  if (input !== undefined) {
    void digestOf(input).then((d) => {
      entries = entries.map((e) => (e.seq === entry.seq ? { ...e, digest: d } : e));
      emit();
    });
  }
}

export function clearTrace(): void {
  entries = [];
  emit();
}

function subscribe(fn: () => void): () => void {
  listeners.add(fn);
  return () => listeners.delete(fn);
}

export function useTrace(): TraceEntry[] {
  return useSyncExternalStore(subscribe, () => entries, () => entries);
}
