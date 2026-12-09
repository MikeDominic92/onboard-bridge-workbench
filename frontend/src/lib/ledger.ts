// Tamper-evident SHA-256 hash-chained audit receipt ledger (genesis-anchored).

import { canonicalJson, sha256Hex } from "./crypto";
import type { Receipt, ReceiptVerifyResult } from "./types";

export const GENESIS_PREV = "0".repeat(64);
const LEDGER_EPOCH_MS = Date.parse("2026-12-07T09:00:00Z");

type ReceiptBody = Omit<Receipt, "receipt_hash">;

export async function hashReceipt(body: ReceiptBody): Promise<string> {
  return sha256Hex(
    canonicalJson({
      sequence: body.sequence,
      profile: body.profile,
      action_type: body.action_type,
      actor: body.actor,
      subject_ref: body.subject_ref,
      payload_sha256: body.payload_sha256,
      prev_hash: body.prev_hash,
      created_at: body.created_at,
    }),
  );
}

export class ReceiptLedger {
  private receipts: Receipt[] = [];

  list(): Receipt[] {
    return [...this.receipts];
  }

  clear(): void {
    this.receipts = [];
  }

  /** Restore a persisted chain (already ordered by sequence); verify() re-checks every link. */
  load(receipts: Receipt[]): void {
    this.receipts = [...receipts].sort((a, b) => a.sequence - b.sequence);
  }

  async append(entry: { profile: string; action_type: string; actor: string; subject_ref: string; payload: unknown }): Promise<Receipt> {
    const sequence = this.receipts.length;
    const prev = this.receipts[sequence - 1];
    const body: ReceiptBody = {
      sequence,
      profile: entry.profile,
      action_type: entry.action_type,
      actor: entry.actor,
      subject_ref: entry.subject_ref,
      payload_sha256: await sha256Hex(canonicalJson(entry.payload)),
      prev_hash: prev ? prev.receipt_hash : GENESIS_PREV,
      // Deterministic logical clock: receipts are spaced 97 s apart from the ledger epoch.
      created_at: new Date(LEDGER_EPOCH_MS + sequence * 97_000).toISOString().replace(".000Z", "Z"),
    };
    const receipt: Receipt = { ...body, receipt_hash: await hashReceipt(body) };
    this.receipts.push(receipt);
    return receipt;
  }

  async verify(): Promise<ReceiptVerifyResult> {
    return verifyChain(this.receipts);
  }
}

export async function verifyChain(receipts: Receipt[]): Promise<ReceiptVerifyResult> {
  let verified = 0;
  let brokenAt: number | null = null;
  for (let i = 0; i < receipts.length; i++) {
    const r = receipts[i] as Receipt;
    const expectedPrev = i === 0 ? GENESIS_PREV : (receipts[i - 1] as Receipt).receipt_hash;
    const { receipt_hash: _ignored, ...body } = r;
    const recomputed = await hashReceipt(body);
    if (r.prev_hash !== expectedPrev || recomputed !== r.receipt_hash || r.sequence !== i) {
      brokenAt = i;
      break;
    }
    verified++;
  }
  return { valid: brokenAt === null, total: receipts.length, verified, broken_at: brokenAt, receipts: [...receipts] };
}
