// claims.json is the single source of truth for every published number. It is generated from
// evals/results/latest.json by scripts/sync_claims.py; README and UI both render from it.
import claimsJson from "../../../claims.json";

export interface Claims {
  seed: number;
  golden_sha256: string;
  display: {
    eval_pass: string;
    fault_accuracy: string;
    fault_accuracy_ci: string;
    email_word_limit: string;
    jargon_free: string;
    pii_leak_rate: string;
    brier_skill_score: string;
  };
  proof_anchor: {
    live_b2b_tickets: number;
    monthly_throughput_multiple: number;
    zero_edit_rate: number;
    reopened_tickets: number;
    kb_pages: number;
    audit_receipts: number;
    eval_lab_runs: number;
    eval_lab_bss: number;
  };
}

export const CLAIMS: Claims = claimsJson as Claims;
