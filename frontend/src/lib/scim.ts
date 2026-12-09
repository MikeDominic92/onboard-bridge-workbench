// Deterministic HRIS roster vs SCIM /Users + /Groups reconciler.

import { redactPii } from "./redact";
import type { ScimConflict, ScimConflictType, ScimReconcileRequest, ScimReconcileResult } from "./types";

const PRIORITY: Exclude<ScimConflictType, "SCIM_OK">[] = [
  "DUPLICATE_EXTERNAL_ID_409",
  "ORPHANED_DEPROVISIONED_USER",
  "GROUP_DRIFT",
  "MISSING_MANAGER_ID",
  "MISSING_DEPARTMENT",
];

const mask = (s: string) => redactPii(s).text;

export function reconcileScim(req: ScimReconcileRequest, evidenceId: string): ScimReconcileResult {
  const conflicts: ScimConflict[] = [];
  let n = 0;
  const id = () => `${evidenceId}-C${String(++n).padStart(2, "0")}`;
  const hrisByExt = new Map(req.hris_roster.map((r) => [r.external_id, r]));
  const hrisByEmployee = new Map(req.hris_roster.map((r) => [r.employee_id, r]));

  // 1. 409 duplicate externalId (two SCIM users, or HRIS identity colliding with an existing SCIM user)
  const byExt = new Map<string, string[]>();
  for (const u of req.scim_users) byExt.set(u.externalId, [...(byExt.get(u.externalId) ?? []), u.userName]);
  for (const [ext, names] of byExt) {
    const distinct = [...new Set(names)];
    if (distinct.length > 1) {
      conflicts.push({
        id: id(),
        type: "DUPLICATE_EXTERNAL_ID_409",
        title: "409 Duplicate External ID",
        http_status: 409,
        severity: "block",
        subject: ext,
        detail: `SCIM /Users holds ${distinct.length} accounts bound to externalId ${ext} (${distinct.map(mask).join(", ")}). The next POST /Users returns 409 uniqueness.`,
        remediation: `Merge the duplicate SCIM accounts: keep the one matching the HRIS email, PATCH the other to active=false, then clear its externalId before re-running sync.`,
      });
    }
  }
  for (const r of req.hris_roster) {
    if (r.status !== "active") continue;
    const clash = req.scim_users.find(
      (u) => u.externalId === r.external_id && u.userName.toLowerCase() !== r.email.toLowerCase(),
    );
    const alreadyReported = conflicts.some((c) => c.subject === r.external_id);
    if (clash && !alreadyReported) {
      conflicts.push({
        id: id(),
        type: "DUPLICATE_EXTERNAL_ID_409",
        title: "409 Duplicate External ID",
        http_status: 409,
        severity: "block",
        subject: r.external_id,
        detail: `HRIS record ${r.employee_id} (${mask(r.email)}) maps to externalId ${r.external_id}, already bound to SCIM user ${mask(clash.userName)}. Provisioning returns 409 uniqueness.`,
        remediation: `Confirm which person owns ${r.external_id} in the HRIS, then update the stale SCIM user's externalId (PATCH) so the HRIS identity can provision.`,
      });
    }
  }

  // 2. Orphaned deprovisioned users
  for (const u of req.scim_users) {
    if (!u.active) continue;
    const h = hrisByExt.get(u.externalId);
    if (!h || h.status === "terminated") {
      const groups = req.scim_groups.filter((g) => g.members.includes(u.externalId)).map((g) => g.displayName);
      conflicts.push({
        id: id(),
        type: "ORPHANED_DEPROVISIONED_USER",
        title: "Orphaned Deprovisioned User",
        http_status: null,
        severity: "block",
        subject: u.externalId,
        detail: `${mask(u.userName)} is ${h ? "terminated in the HRIS" : "absent from the HRIS"} but still active in SCIM${
          groups.length ? ` and a member of ${groups.join(", ")}` : ""
        }. Access was never revoked.`,
        remediation: `PATCH /Users/${u.id} with active=false, remove the user from ${groups.length ? groups.join(", ") : "all groups"}, and confirm the IdP deprovisioning rule fires on HRIS termination.`,
      });
    }
  }

  // 3. Group drift (active HRIS users only)
  for (const g of req.scim_groups) {
    const expected = req.hris_roster
      .filter((r) => r.status === "active" && r.department && req.department_groups[r.department] === g.displayName)
      .map((r) => r.external_id);
    const missing = expected.filter((e) => !g.members.includes(e));
    const extra = g.members.filter((m) => {
      const h = hrisByExt.get(m);
      return h && h.status === "active" && h.department && req.department_groups[h.department] !== g.displayName;
    });
    if (missing.length || extra.length) {
      conflicts.push({
        id: id(),
        type: "GROUP_DRIFT",
        title: "Group Drift",
        http_status: null,
        severity: "warn",
        subject: g.displayName,
        detail: `${g.displayName}: ${missing.length} expected member(s) missing${missing.length ? ` (${missing.join(", ")})` : ""}, ${
          extra.length
        } unexpected member(s)${extra.length ? ` (${extra.join(", ")})` : ""} versus HRIS department mapping.`,
        remediation: `PATCH /Groups/${g.id} to add ${missing.length ? missing.join(", ") : "no one"} and remove ${
          extra.length ? extra.join(", ") : "no one"
        }; then confirm the IdP group push rule uses the HRIS department attribute.`,
      });
    }
  }

  // 4. Missing / dangling manager ID
  for (const r of req.hris_roster) {
    if (r.status !== "active" || r.is_top_level) continue;
    const dangling = r.manager_id !== null && r.manager_id !== "" && !hrisByEmployee.has(r.manager_id);
    if (!r.manager_id || dangling) {
      conflicts.push({
        id: id(),
        type: "MISSING_MANAGER_ID",
        title: "Missing Manager ID",
        http_status: null,
        severity: "warn",
        subject: r.employee_id,
        detail: dangling
          ? `HRIS record ${r.employee_id} references manager ${r.manager_id}, who does not exist in the roster export.`
          : `HRIS record ${r.employee_id} (${mask(r.email)}) has no manager ID; manager-approval assignments and escalations cannot route.`,
        remediation: `Ask the HRIS admin to populate manager_id for ${r.employee_id} (or flag the record as top-level), then re-export the roster.`,
      });
    }
  }

  // 5. Missing department
  for (const r of req.hris_roster) {
    if (r.status !== "active") continue;
    if (!r.department) {
      conflicts.push({
        id: id(),
        type: "MISSING_DEPARTMENT",
        title: "Missing Department",
        http_status: null,
        severity: "warn",
        subject: r.employee_id,
        detail: `HRIS record ${r.employee_id} (${mask(r.email)}) has no department, so no group or training curriculum can be assigned.`,
        remediation: `Populate the department field for ${r.employee_id} in the HRIS and map it to a SCIM group, then re-run sync.`,
      });
    }
  }

  const primary = PRIORITY.find((t) => conflicts.some((c) => c.type === t));
  conflicts.sort((a, b) => PRIORITY.indexOf(a.type) - PRIORITY.indexOf(b.type));
  return {
    evidence_id: evidenceId,
    fault_code: primary ?? "SCIM_OK",
    status: conflicts.some((c) => c.severity === "block") ? "block" : conflicts.length ? "warn" : "pass",
    confidence: primary ? 0.96 : 0.94,
    summary: {
      hris_records: req.hris_roster.length,
      hris_active: req.hris_roster.filter((r) => r.status === "active").length,
      scim_users: req.scim_users.length,
      scim_active: req.scim_users.filter((u) => u.active).length,
      scim_groups: req.scim_groups.length,
      conflicts: conflicts.length,
    },
    conflicts,
  };
}
