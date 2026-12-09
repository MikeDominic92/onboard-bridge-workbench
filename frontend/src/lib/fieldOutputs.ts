// One-click SE field outputs: scrubbed Python repros, cURL commands, plain-English customer
// updates, and audit receipt JSON. Pure string builders; every value passes through redactPii and
// secrets are always read from environment variables, never embedded.

import { buildDraft } from "./comms";
import { canonicalJson, sha256Hex } from "./crypto";
import { redactPii } from "./redact";
import { SEED } from "./fixtures";
import type { ProfileId, TenantSummary } from "./types";

const scrub = (s: string) => redactPii(s).text;
const pyStr = (s: string) => JSON.stringify(s);
const shSingle = (s: string) => `'${s.replace(/'/g, `'\\''`)}'`;

/* ---------------------------------------------------------------- cURL */

export function curlCommand(opts: { method: string; url: string; headers: Array<[string, string]>; body?: string | null }): string {
  const lines = [`curl -sS -i -X ${opts.method} ${shSingle(scrub(opts.url))}`];
  for (const [k, v] of opts.headers) lines.push(`  -H ${v.startsWith("$") ? `"${k}: ${v}"` : shSingle(`${k}: ${v}`)}`);
  if (opts.body != null) lines.push(`  --data-binary ${shSingle(scrub(opts.body))}`);
  return lines.join(" \\\n") + "\n";
}

export function samlCurl(acsUrl: string): string {
  return [
    "# Replays a captured assertion against the SP ACS endpoint (POST binding).",
    "# Save the decoded XML as assertion.xml first; nothing here carries a credential.",
    `curl -sS -i -X POST ${shSingle(scrub(acsUrl))} \\`,
    `  --data-urlencode "SAMLResponse=$(base64 < assertion.xml | tr -d '\\n')" \\`,
    `  --data-urlencode "RelayState=onboardbridge-repro"`,
    "",
  ].join("\n");
}

export function scimCurl(base: string, replay: { method: string; path: string; body: unknown | null }): string {
  return curlCommand({
    method: replay.method,
    url: `${base.replace(/\/$/, "")}${replay.path}`,
    headers: [
      ["Authorization", "Bearer $SCIM_TOKEN"],
      ["Content-Type", "application/scim+json"],
      ["Accept", "application/scim+json"],
    ],
    body: replay.body == null ? null : JSON.stringify(replay.body, null, 2),
  });
}

/* ---------------------------------------------------------------- Python repros (20 lines) */

export function samlPythonRepro(o: { evidenceId: string; fault: string; entityId: string; acsUrl: string }): string {
  const lines = [
    "#!/usr/bin/env python3",
    `"""OnboardBridge SAML repro ${o.evidenceId}: ${o.fault}. Usage: python3 saml_check.py assertion.xml (XML or base64)."""`,
    "import base64, datetime as dt, ssl, sys, tempfile, xml.etree.ElementTree as ET",
    `NS = {"a": "urn:oasis:names:tc:SAML:2.0:assertion", "ds": "http://www.w3.org/2000/09/xmldsig#"}`,
    `EXPECTED_ISSUER, EXPECTED_ACS = ${pyStr(scrub(o.entityId))}, ${pyStr(scrub(o.acsUrl))}`,
    `raw = open(sys.argv[1], "rb").read().strip()`,
    `root = ET.fromstring(raw if raw.startswith(b"<") else base64.b64decode(raw))`,
    `a = root.find(".//a:Assertion", NS)`,
    `scd = a.find(".//a:SubjectConfirmationData", NS)`,
    "now = dt.datetime.now(dt.timezone.utc)",
    `skew = (dt.datetime.fromisoformat(a.get("IssueInstant").replace("Z", "+00:00")) - now).total_seconds()`,
    `pem = "-----BEGIN CERTIFICATE-----\\n" + "".join(a.findtext(".//ds:X509Certificate", "", NS).split()) + "\\n-----END CERTIFICATE-----\\n"`,
    `with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as f: f.write(pem)`,
    `not_after = dt.datetime.strptime(ssl._ssl._test_decode_cert(f.name)["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=dt.timezone.utc)`,
    `print("issuer_ok:", a.findtext("a:Issuer", "", NS).strip() == EXPECTED_ISSUER)`,
    `print("acs_ok:", root.get("Destination") == EXPECTED_ACS and scd is not None and scd.get("Recipient") == EXPECTED_ACS)`,
    `print("cert_not_after:", not_after.isoformat(), "expired:", not_after < now)`,
    `print("nameid_present:", bool(a.findtext(".//a:NameID", "", NS).strip()))`,
    `print("clock_skew_s:", round(skew), "within_300s:", abs(skew) <= 300)`,
    `print("sig_alg:", getattr(a.find(".//ds:SignatureMethod", NS), "attrib", {}).get("Algorithm", "none"))`,
  ];
  return lines.join("\n") + "\n";
}

export function scimPythonRepro(o: { evidenceId: string; fault: string; base: string; replay: { method: string; path: string; body: unknown | null } }): string {
  const body = o.replay.body == null ? "None" : `${pyStr(scrub(JSON.stringify(o.replay.body)))}.encode()`;
  const lines = [
    "#!/usr/bin/env python3",
    `"""OnboardBridge SCIM repro ${o.evidenceId}: ${o.fault}. Synthetic .invalid data; token read from SCIM_TOKEN."""`,
    "import json, os, sys, urllib.error, urllib.request",
    `BASE = os.environ.get("SCIM_BASE", ${pyStr(scrub(o.base))})`,
    `TOKEN = os.environ.get("SCIM_TOKEN", "replace-with-test-token")`,
    `METHOD, PATH = ${pyStr(o.replay.method)}, ${pyStr(o.replay.path)}`,
    `BODY = ${body}`,
    `HEADERS = {"Authorization": "Bearer " + TOKEN, "Content-Type": "application/scim+json", "Accept": "application/scim+json"}`,
    "req = urllib.request.Request(BASE + PATH, BODY, HEADERS, method=METHOD)",
    "try:",
    "    with urllib.request.urlopen(req, timeout=15) as r:",
    "        status, payload = r.status, r.read()",
    "except urllib.error.HTTPError as e:",
    "    status, payload = e.code, e.read()",
    "except urllib.error.URLError as e:",
    `    sys.exit(f"transport error: {e.reason}")`,
    `doc = json.loads(payload or b"{}")`,
    `print("status:", status, "scimType:", doc.get("scimType"), "detail:", doc.get("detail"))`,
    `print("uniqueness_conflict:", status == 409 or doc.get("scimType") == "uniqueness")`,
    `print("resources:", doc.get("totalResults", "n/a"))`,
  ];
  return lines.join("\n") + "\n";
}

/* ---------------------------------------------------------------- Customer update */

const GENERIC: Record<"saml" | "scim" | "webhook", { subject: string; body: string }> = {
  saml: {
    subject: "Update: employee sign-in is paused while we fix a settings mismatch",
    body: "We found a mismatch between your sign-in provider settings and ours. Employees may be turned away at sign-in until it is fixed. No employee records were exposed or changed.",
  },
  scim: {
    subject: "Update: some employee accounts did not sync from your HR system",
    body: "A few employee records from your HR system were rejected during the nightly sync, so those people may not see their assigned training yet. No employee records were exposed or changed.",
  },
  webhook: {
    subject: "Update: training status notices to your systems are delayed",
    body: "Some automatic status notices we send to your systems were not accepted. Training itself is unaffected, but your dashboards may lag. No employee records were exposed or changed.",
  },
};

export function customerUpdate(fault: string, family: "saml" | "scim" | "webhook", tenant: TenantSummary): string {
  const draft = buildDraft(fault, { tenant: tenant.name, idp: tenant.idp, hris: tenant.hris }, [], "UPDATE");
  if (draft) return `Subject: ${draft.email.subject}\n\n${draft.email.body}\n`;
  const g = GENERIC[family];
  return [
    `Subject: ${g.subject}`,
    "",
    `Hi ${tenant.name} team,`,
    "",
    g.body,
    "",
    "What we will do: our integration team has the exact error and will confirm the fix with one pilot employee before anyone else is affected.",
    "",
    "We will send our next update by end of day tomorrow, or sooner if anything changes.",
    "",
    "Best regards,\nOnboarding Desk",
    "",
  ].join("\n");
}

/* ---------------------------------------------------------------- Audit receipt */

export async function auditReceipt(o: {
  kind: string;
  profile: ProfileId;
  evidenceId: string;
  faultCode: string;
  status: string;
  inputSha256: string | null;
  findings: Array<{ id: string; status: string; label: string; detail: string }>;
  extra?: Record<string, unknown>;
}): Promise<{ name: string; text: string; type: string }> {
  const body = {
    receipt_type: "onboardbridge.diagnostic.v1",
    kind: o.kind,
    profile: o.profile,
    seed: SEED,
    generated_at: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
    evidence_id: o.evidenceId,
    fault_code: o.faultCode,
    status: o.status,
    input_sha256: o.inputSha256,
    findings: o.findings.map((f) => ({ ...f, detail: scrub(f.detail) })),
    ...(o.extra ?? {}),
    pii_policy: "All values scrubbed with the OnboardBridge PII redactor before export.",
  };
  const receipt_sha256 = await sha256Hex(canonicalJson(body));
  return {
    name: `audit-receipt-${o.evidenceId}.json`,
    text: JSON.stringify({ ...body, receipt_sha256 }, null, 2) + "\n",
    type: "application/json",
  };
}

/* ---------------------------------------------------------------- Ledger (Comms) */

/** Live: asks the API to re-verify. Standalone: recomputes every link offline from the exported JSON. */
export function ledgerPythonRepro(mode: "live" | "standalone", origin: string): string {
  if (mode === "live") {
    return [
      "#!/usr/bin/env python3",
      `"""OnboardBridge ledger check: ask the API to recompute every SHA-256 link from genesis."""`,
      "import json, urllib.request",
      `with urllib.request.urlopen(${pyStr(`${origin}/api/receipts/verify`)}, timeout=10) as r:`,
      "    doc = json.load(r)",
      `print("valid:", doc.get("valid"), "receipts:", doc.get("total_receipts", doc.get("total")), "broken_at:", doc.get("broken_at"))`,
      "",
    ].join("\n");
  }
  return [
    "#!/usr/bin/env python3",
    `"""OnboardBridge ledger check: recompute every SHA-256 link in the exported audit receipt JSON."""`,
    "import hashlib, json, sys",
    `doc = json.load(open(sys.argv[1] if len(sys.argv) > 1 else "audit-ledger.json"))`,
    `FIELDS = ("sequence", "profile", "action_type", "actor", "subject_ref", "payload_sha256", "prev_hash", "created_at")`,
    `prev, ok = "0" * 64, 0`,
    `for r in doc["receipts"]:`,
    `    body = json.dumps({k: r[k] for k in FIELDS}, sort_keys=True, separators=(",", ":"), ensure_ascii=False)`,
    "    digest = hashlib.sha256(body.encode()).hexdigest()",
    `    if r["prev_hash"] != prev or digest != r["receipt_hash"]:`,
    `        sys.exit(f"chain broken at receipt #{r['sequence']}")`,
    "    prev, ok = digest, ok + 1",
    `print(f"chain valid: {ok}/{len(doc['receipts'])} links verified")`,
    "",
  ].join("\n");
}

export function ledgerCurl(mode: "live" | "standalone", origin: string): string {
  const base = mode === "live" ? origin : "http://127.0.0.1:8000";
  return [
    mode === "live" ? "# Re-verify the receipt chain on the live API." : "# Standalone preview has no API. Start it with: python run.py",
    `curl -sS ${shSingle(`${base}/api/receipts/verify`)}`,
    "",
  ].join("\n");
}
