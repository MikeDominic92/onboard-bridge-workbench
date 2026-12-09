"""Deterministic HRIS roster vs SCIM /Users + /Groups reconciler."""

from __future__ import annotations

from collections import Counter, defaultdict
from typing import Any

from ..db import canonical_json, sha256_hex
from ..guardrails.policy import scrub_pii

FAULT_PRIORITY = (
    "SCIM_409_DUPLICATE_EXTERNAL_ID",
    "ORPHANED_DEPROVISIONED_USER",
    "MISSING_MANAGER_ID",
    "MISSING_DEPARTMENT",
    "GROUP_MEMBERSHIP_DRIFT",
)
SCIM_FAULT_CODES = FAULT_PRIORITY + ("SYNC_CLEAN",)

FAULT_META: dict[str, dict[str, Any]] = {
    "SCIM_409_DUPLICATE_EXTERNAL_ID": {
        "severity": "critical",
        "http_equivalent": 409,
        "action": "Merge or retire the duplicate SCIM user, then re-run the HRIS push so the externalId maps to exactly one account.",
    },
    "ORPHANED_DEPROVISIONED_USER": {
        "severity": "critical",
        "http_equivalent": 410,
        "action": "PATCH the SCIM user to active=false and remove group memberships; confirm the HRIS termination feed reaches the connector.",
    },
    "MISSING_MANAGER_ID": {
        "severity": "high",
        "http_equivalent": 400,
        "action": "Populate the manager employee ID in the HRIS record (or the roster export mapping) before the next sync.",
    },
    "MISSING_DEPARTMENT": {
        "severity": "medium",
        "http_equivalent": 400,
        "action": "Populate the department attribute in the HRIS record or map a default cost center in the connector.",
    },
    "GROUP_MEMBERSHIP_DRIFT": {
        "severity": "medium",
        "http_equivalent": 412,
        "action": "Re-push group memberships from the HRIS source of truth; avoid manual group edits in the target app.",
    },
}

CONFIDENCE_SINGLE = 0.98
CONFIDENCE_CLEAN = 0.97


def _s(v: Any) -> str:
    return "" if v is None else str(v).strip()


def _is_active_hris(user: dict[str, Any]) -> bool:
    return _s(user.get("status") or "active").lower() in ("active", "leave", "on_leave")


def reconcile_scim(
    hris_roster: list[dict[str, Any]] | None,
    scim_users: list[dict[str, Any]] | None,
    scim_groups: list[dict[str, Any]] | None = None,
    run_id: str | None = None,
) -> dict[str, Any]:
    hris_roster = list(hris_roster or [])
    scim_users = list(scim_users or [])
    scim_groups = list(scim_groups or [])

    conflicts: list[dict[str, Any]] = []

    def add(code: str, employee_id: str, email: str, detail: str) -> None:
        meta = FAULT_META[code]
        conflicts.append(
            {
                "fault_code": code,
                "severity": meta["severity"],
                "http_equivalent": meta["http_equivalent"],
                "employee_id": employee_id,
                "email": scrub_pii(email)[0],
                "detail": scrub_pii(detail)[0],
                "recommended_action": meta["action"],
            }
        )

    # Index SCIM users by externalId (first wins) and by userName.
    by_ext: dict[str, dict[str, Any]] = {}
    by_username: dict[str, dict[str, Any]] = {}
    ext_counts = Counter(_s(u.get("externalId")) for u in scim_users if _s(u.get("externalId")))
    for u in scim_users:
        ext = _s(u.get("externalId"))
        if ext and ext not in by_ext:
            by_ext[ext] = u
        name = _s(u.get("userName")).lower()
        if name and name not in by_username:
            by_username[name] = u

    hris_ids = Counter(_s(h.get("employee_id")) for h in hris_roster if _s(h.get("employee_id")))
    hris_by_id = {}
    for h in hris_roster:
        hris_by_id.setdefault(_s(h.get("employee_id")), h)

    # 1. 409 duplicate externalId (in SCIM, in HRIS, or a userName collision on create).
    for ext, n in sorted(ext_counts.items()):
        if n > 1:
            h = hris_by_id.get(ext, {})
            names = sorted({_s(u.get("userName")) for u in scim_users if _s(u.get("externalId")) == ext})
            add(
                "SCIM_409_DUPLICATE_EXTERNAL_ID",
                ext,
                _s(h.get("email")) or (names[0] if names else ""),
                f"externalId {ext} is claimed by {n} SCIM users ({', '.join(names)}); the next POST /Users returns 409 Conflict.",
            )
    for emp, n in sorted(hris_ids.items()):
        if n > 1:
            add(
                "SCIM_409_DUPLICATE_EXTERNAL_ID",
                emp,
                _s(hris_by_id[emp].get("email")),
                f"HRIS roster lists employee ID {emp} {n} times; the second create returns 409 Conflict.",
            )
    for h in hris_roster:
        emp = _s(h.get("employee_id"))
        email = _s(h.get("email")).lower()
        if emp and emp not in by_ext and email in by_username:
            other = _s(by_username[email].get("externalId"))
            if other and other != emp:
                add(
                    "SCIM_409_DUPLICATE_EXTERNAL_ID",
                    emp,
                    email,
                    f"userName already exists with externalId {other}; creating employee {emp} returns 409 Conflict (likely a rehire).",
                )

    # 2. Orphaned deprovisioned users.
    for h in hris_roster:
        emp = _s(h.get("employee_id"))
        u = by_ext.get(emp)
        if u is not None and not _is_active_hris(h) and bool(u.get("active", True)):
            add(
                "ORPHANED_DEPROVISIONED_USER",
                emp,
                _s(h.get("email")),
                f"HRIS status is '{_s(h.get('status'))}' but SCIM user {_s(u.get('id'))} is still active=true.",
            )
    for ext, u in by_ext.items():
        if ext not in hris_by_id and bool(u.get("active", True)):
            add(
                "ORPHANED_DEPROVISIONED_USER",
                ext,
                _s(u.get("userName")),
                f"Active SCIM user {_s(u.get('id'))} has no matching HRIS record (removed from roster, never deprovisioned).",
            )

    # 3/4. Missing attributes on active HRIS users.
    for h in hris_roster:
        if not _is_active_hris(h):
            continue
        emp = _s(h.get("employee_id"))
        if not _s(h.get("manager_id")):
            add("MISSING_MANAGER_ID", emp, _s(h.get("email")), "Active employee has no manager ID; manager-routed assignments and approvals cannot be created.")
        if not _s(h.get("department")):
            add("MISSING_DEPARTMENT", emp, _s(h.get("email")), "Active employee has no department; department-scoped groups and curricula cannot be assigned.")

    # 5. Group membership drift for active, matched users.
    actual_groups: dict[str, set[str]] = defaultdict(set)
    for g in scim_groups:
        gname = _s(g.get("displayName"))
        for m in g.get("members", []) or []:
            mid = _s(m.get("value") if isinstance(m, dict) else m)
            if mid:
                actual_groups[mid].add(gname)
    for h in hris_roster:
        if not _is_active_hris(h):
            continue
        emp = _s(h.get("employee_id"))
        u = by_ext.get(emp)
        if u is None or "groups" not in h:
            continue
        expected = {_s(g) for g in (h.get("groups") or []) if _s(g)}
        actual = actual_groups.get(_s(u.get("id")), set())
        if expected != actual:
            missing = sorted(expected - actual)
            extra = sorted(actual - expected)
            parts = []
            if missing:
                parts.append("missing from " + ", ".join(missing))
            if extra:
                parts.append("unexpected in " + ", ".join(extra))
            add("GROUP_MEMBERSHIP_DRIFT", emp, _s(h.get("email")), "SCIM group membership drifted: " + "; ".join(parts) + ".")

    codes = [c["fault_code"] for c in conflicts]
    present = [f for f in FAULT_PRIORITY if f in codes]
    primary = present[0] if present else "SYNC_CLEAN"
    if primary == "SYNC_CLEAN":
        confidence = CONFIDENCE_CLEAN
    elif len(present) == 1:
        confidence = CONFIDENCE_SINGLE
    else:
        confidence = max(0.85, round(CONFIDENCE_SINGLE - 0.04 * (len(present) - 1), 2))

    severities = {c["severity"] for c in conflicts}
    status = "blocked" if "critical" in severities else ("warning" if conflicts else "healthy")

    _, report = scrub_pii(canonical_json({"hris_roster": hris_roster, "scim_users": scim_users, "scim_groups": scim_groups}))
    evidence_id = "EV-SCIM-" + sha256_hex(canonical_json([hris_roster, scim_users, scim_groups]))[:10].upper()

    return {
        "run_id": run_id,
        "status": status,
        "primary_fault": primary,
        "all_faults": present,
        "confidence": confidence,
        "summary": {
            "hris_count": len(hris_roster),
            "scim_user_count": len(scim_users),
            "conflicts_count": len(conflicts),
            "orphans_count": codes.count("ORPHANED_DEPROVISIONED_USER"),
            "missing_attribute_count": codes.count("MISSING_MANAGER_ID") + codes.count("MISSING_DEPARTMENT"),
        },
        "conflicts": conflicts,
        "redaction_report": report,
        "evidence_id": evidence_id,
    }
