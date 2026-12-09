// HRIS roster CSV dry-run: parse an editable export and preview, row by row, what a provisioning
// commit would do BEFORE anything is written. Pure and synchronous so every keystroke recomputes.
// Columns: employee_id,email,full_name,department,manager_id,status (any order, header required).

export const CSV_COLUMNS = ["employee_id", "email", "full_name", "department", "manager_id", "status"] as const;
type Column = (typeof CSV_COLUMNS)[number];

export type RowAction = "ASSIGN" | "SKIP_MANAGER" | "SKIP_DEPT" | "BLOCK_DUPLICATE" | "DEPROVISION" | "REJECT_ROW";

export interface DryRunRow {
  line: number;
  employee_id: string;
  email: string;
  full_name: string;
  department: string;
  manager_id: string;
  status: string;
  action: RowAction;
  reason: string;
}

export interface DryRunCounts {
  assigned: number;
  skipped_missing_manager: number;
  skipped_missing_dept: number;
  duplicate_emails: number;
  deprovisioned: number;
  rejected_rows: number;
  total_rows: number;
}

export interface DryRunResult {
  counts: DryRunCounts;
  rows: DryRunRow[];
  fault_code: "SCIM_OK" | "DUPLICATE_EXTERNAL_ID_409" | "MISSING_MANAGER_ID" | "MISSING_DEPARTMENT" | "ORPHANED_DEPROVISIONED_USER";
}

export class CsvError extends Error {}

export const MAX_CSV_ROWS = 2000;
/** manager_id value that marks the top of the org chart (no manager by design). */
export const ROOT_MANAGER = "ROOT";

/** RFC 4180 field splitter: quoted fields, doubled quotes, commas inside quotes. */
export function parseCsv(text: string): string[][] {
  const rows: string[][] = [];
  let row: string[] = [];
  let field = "";
  let quoted = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i] as string;
    if (quoted) {
      if (c === '"') {
        if (text[i + 1] === '"') {
          field += '"';
          i++;
        } else quoted = false;
      } else field += c;
      continue;
    }
    if (c === '"' && field === "") quoted = true;
    else if (c === ",") {
      row.push(field);
      field = "";
    } else if (c === "\n" || c === "\r") {
      if (c === "\r" && text[i + 1] === "\n") i++;
      row.push(field);
      rows.push(row);
      row = [];
      field = "";
    } else field += c;
  }
  if (field !== "" || row.length > 0) {
    row.push(field);
    rows.push(row);
  }
  return rows;
}

const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

export function dryRunCsv(text: string): DryRunResult {
  const table = parseCsv(text.replace(/^﻿/, ""));
  const header = (table[0] ?? []).map((h) => h.trim().toLowerCase());
  const missing = CSV_COLUMNS.filter((c) => !header.includes(c));
  if (table.length === 0 || missing.length > 0) {
    throw new CsvError(`Header row must name ${CSV_COLUMNS.join(", ")}. Missing: ${missing.join(", ") || "header row"}.`);
  }
  const idx = Object.fromEntries(CSV_COLUMNS.map((c) => [c, header.indexOf(c)])) as Record<Column, number>;
  const body = table.slice(1).map((cells, i) => ({ cells, line: i + 2 })).filter(({ cells }) => cells.some((c) => c.trim() !== ""));
  if (body.length > MAX_CSV_ROWS) throw new CsvError(`Dry run caps at ${MAX_CSV_ROWS} rows; this export has ${body.length}.`);

  const rows: DryRunRow[] = body.map(({ cells, line }) => {
    const get = (c: Column) => (cells[idx[c]] ?? "").trim();
    return {
      line,
      employee_id: get("employee_id"),
      email: get("email"),
      full_name: get("full_name"),
      department: get("department"),
      manager_id: get("manager_id"),
      status: get("status").toLowerCase(),
      action: "ASSIGN" as RowAction,
      reason: "",
    };
  });

  const ids = new Set(rows.map((r) => r.employee_id).filter(Boolean));
  const emailCount = new Map<string, number>();
  for (const r of rows) {
    if (r.status === "active" && r.email) emailCount.set(r.email.toLowerCase(), (emailCount.get(r.email.toLowerCase()) ?? 0) + 1);
  }

  for (const r of rows) {
    if (!r.employee_id || !EMAIL.test(r.email) || !["active", "terminated"].includes(r.status)) {
      r.action = "REJECT_ROW";
      r.reason = !r.employee_id ? "employee_id is empty" : !EMAIL.test(r.email) ? "email is malformed" : `status "${r.status}" is not active or terminated`;
    } else if (r.status === "terminated") {
      r.action = "DEPROVISION";
      r.reason = "terminated in HRIS: deactivate the SCIM user and remove group memberships";
    } else if ((emailCount.get(r.email.toLowerCase()) ?? 0) > 1) {
      r.action = "BLOCK_DUPLICATE";
      r.reason = `email shared by ${emailCount.get(r.email.toLowerCase())} active rows; POST /Users would return 409 uniqueness`;
    } else if (!r.manager_id || (r.manager_id !== ROOT_MANAGER && !ids.has(r.manager_id))) {
      r.action = "SKIP_MANAGER";
      r.reason = r.manager_id ? `manager ${r.manager_id} is not in this export` : "manager_id is empty; approvals cannot route";
    } else if (!r.department) {
      r.action = "SKIP_DEPT";
      r.reason = "department is empty; no group or curriculum maps";
    } else {
      r.action = "ASSIGN";
      r.reason = `assign to ${r.department}`;
    }
  }

  const count = (a: RowAction) => rows.filter((r) => r.action === a).length;
  const counts: DryRunCounts = {
    assigned: count("ASSIGN"),
    skipped_missing_manager: count("SKIP_MANAGER"),
    skipped_missing_dept: count("SKIP_DEPT"),
    duplicate_emails: count("BLOCK_DUPLICATE"),
    deprovisioned: count("DEPROVISION"),
    rejected_rows: count("REJECT_ROW"),
    total_rows: rows.length,
  };
  const fault_code: DryRunResult["fault_code"] = counts.duplicate_emails
    ? "DUPLICATE_EXTERNAL_ID_409"
    : counts.skipped_missing_manager
      ? "MISSING_MANAGER_ID"
      : counts.skipped_missing_dept
        ? "MISSING_DEPARTMENT"
        : counts.deprovisioned
          ? "ORPHANED_DEPROVISIONED_USER"
          : "SCIM_OK";
  return { counts, rows, fault_code };
}

const FIRST = ["Avery", "Jordan", "Riley", "Casey", "Taylor", "Drew", "Parker", "Skyler", "Morgan", "Quinn", "Rowan", "Emerson", "Hayden", "Logan", "Reese", "Sage", "Blake", "Cameron", "Dakota", "Finley"];
const LAST = ["Quinn", "Ellis", "Morgan", "Brooks", "Reed", "Holloway", "Lane", "Vance", "Hart", "Sutton", "Price", "Calloway", "Marsh", "Bennett", "Ortega", "Lowell", "Frost", "Keller", "Nash", "Wilder"];
const DEPTS = ["Compliance", "Engineering", "Sales", "People Ops", "Support"];

/** Deterministic synthetic roster for a preset, with planted defects. RFC 2606 domain only. */
export function presetCsv(domain: string, prefix: string): string {
  const lines = [CSV_COLUMNS.join(",")];
  for (let i = 0; i < 20; i++) {
    const id = `${prefix}${String(i + 1).padStart(3, "0")}`;
    const first = FIRST[i] as string;
    const last = LAST[(i * 7) % LAST.length] as string;
    let email = `${first.toLowerCase()}.${last.toLowerCase()}@${domain}`;
    let dept = DEPTS[i % DEPTS.length] as string;
    let mgr = i === 0 ? ROOT_MANAGER : `${prefix}${String(i < 5 ? 1 : (i % 4) + 2).padStart(3, "0")}`;
    let status = "active";
    if (i === 6 || i === 13) mgr = ""; // missing manager_id
    if (i === 9) dept = ""; // missing department
    if (i === 16) mgr = `${prefix}999`; // dangling manager reference
    if (i === 11 || i === 18) status = "terminated";
    if (i === 15) email = `${FIRST[4]?.toLowerCase()}.${LAST[(4 * 7) % LAST.length]?.toLowerCase()}@${domain}`; // duplicate of row 5
    const name = first === "Reese" ? `"${last}, ${first}"` : `${first} ${last}`;
    lines.push([id, email, name, dept, mgr, status].join(","));
  }
  return lines.join("\n") + "\n";
}
