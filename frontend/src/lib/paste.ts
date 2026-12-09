// Paste-your-own diagnostics. Everything here runs in the browser: nothing pasted is uploaded.
//   SAML: raw XML, base64 SAMLResponse (POST binding), URL-encoded form bodies, and deflated
//         HTTP-Redirect payloads are decoded, then inspected with the same white-box engine.
//   SCIM: RFC 7644 Error responses (409 uniqueness, 400/422 invalidValue, ...), RFC 7643 User
//         resources, PatchOp bodies, ListResponses, and HRIS roster snapshots are diagnosed.

import { DEMO_NOW, SamlParseError, buildSamlXml, inspectSaml, type SamlFixtureSpec } from "./saml";
import { reconcileScim } from "./scim";
import { redactPii } from "./redact";
import { sha256Hex } from "./crypto";
import type { SamlInspectResult, ScimReconcileRequest, ScimReconcileResult, Status } from "./types";

/* ================================================================ SAML */

export type SamlEncoding = "xml" | "base64" | "form-urlencoded" | "deflate+base64";

export interface SamlAttribute {
  name: string;
  values: string[];
}

export interface SamlPasteResult extends SamlInspectResult {
  encoding: SamlEncoding;
  xml: string;
  attributes: SamlAttribute[];
  extra: Record<string, string>;
  input_sha256: string;
}

const NS_A = "urn:oasis:names:tc:SAML:2.0:assertion";
const NS_P = "urn:oasis:names:tc:SAML:2.0:protocol";

async function inflateRaw(bytes: Uint8Array): Promise<string | null> {
  if (typeof DecompressionStream === "undefined") return null;
  try {
    const stream = new Blob([bytes as BlobPart]).stream().pipeThrough(new DecompressionStream("deflate-raw"));
    return await new Response(stream).text();
  } catch {
    return null;
  }
}

function b64Bytes(s: string): Uint8Array | null {
  const clean = s.replace(/\s+/g, "").replace(/-/g, "+").replace(/_/g, "/");
  if (!/^[A-Za-z0-9+/]+=*$/.test(clean) || clean.length < 16) return null;
  try {
    const bin = atob(clean);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  } catch {
    return null;
  }
}

/** Accepts raw XML, base64, `SAMLResponse=...` form bodies, or deflated redirect payloads. */
export async function decodeSamlInput(raw: string): Promise<{ xml: string; encoding: SamlEncoding }> {
  let text = raw.trim().replace(/^﻿/, "");
  if (!text) throw new SamlParseError("Paste a SAMLResponse first: raw XML, base64, or a SAMLResponse= form body.");
  if (text.startsWith("<")) return { xml: text, encoding: "xml" };
  let encoding: SamlEncoding = "base64";
  const form = /(?:^|[?&])SAML(?:Response|Request)=([^&\s]+)/.exec(text);
  if (form?.[1]) {
    encoding = "form-urlencoded";
    text = form[1];
  }
  if (/%[0-9A-Fa-f]{2}/.test(text)) {
    try {
      text = decodeURIComponent(text.replace(/\+/g, "%20"));
    } catch {
      /* keep as is */
    }
  }
  const bytes = b64Bytes(text);
  if (!bytes) throw new SamlParseError("Input is neither XML nor valid base64. Copy the full SAMLResponse value from the browser network tab.");
  const utf8 = new TextDecoder("utf-8", { fatal: false }).decode(bytes).trim();
  if (utf8.startsWith("<")) return { xml: utf8, encoding };
  const inflated = await inflateRaw(bytes);
  if (inflated?.trim().startsWith("<")) return { xml: inflated.trim(), encoding: "deflate+base64" };
  throw new SamlParseError("Decoded base64 does not contain XML. If this came from a redirect URL, paste the whole query string.");
}

export function extractSamlAttributes(xml: string): SamlAttribute[] {
  const doc = new DOMParser().parseFromString(xml, "application/xml");
  return [...doc.getElementsByTagNameNS(NS_A, "Attribute")].map((el) => ({
    name: el.getAttribute("FriendlyName") || el.getAttribute("Name") || "(unnamed)",
    values: [...el.getElementsByTagNameNS(NS_A, "AttributeValue")].map((v) => redactPii(v.textContent?.trim() ?? "").text),
  }));
}

function samlExtras(xml: string): Record<string, string> {
  const doc = new DOMParser().parseFromString(xml, "application/xml");
  const one = (ns: string, local: string) => doc.getElementsByTagNameNS(ns, local)[0] ?? null;
  const out: Record<string, string> = {};
  const status = one(NS_P, "StatusCode")?.getAttribute("Value");
  if (status) out["Status"] = status.split(":").pop() ?? status;
  const audience = one(NS_A, "Audience")?.textContent?.trim();
  if (audience) out["Audience"] = audience;
  const cond = one(NS_A, "Conditions");
  if (cond) out["Valid window"] = `${cond.getAttribute("NotBefore") ?? "?"} to ${cond.getAttribute("NotOnOrAfter") ?? "?"}`;
  const irt = doc.documentElement?.getAttribute("InResponseTo");
  out["InResponseTo"] = irt ? irt : "(IdP initiated)";
  return out;
}

export async function inspectPastedSaml(
  raw: string,
  opts: { expectedEntityId: string; expectedAcsUrl: string; evaluateAt: string },
): Promise<SamlPasteResult> {
  const { xml, encoding } = await decodeSamlInput(raw);
  const doc = new DOMParser().parseFromString(xml, "application/xml");
  if (doc.getElementsByTagName("parsererror").length === 0) {
    const hasAssertion = doc.getElementsByTagNameNS(NS_A, "Assertion").length > 0;
    if (!hasAssertion && doc.getElementsByTagNameNS(NS_A, "EncryptedAssertion").length > 0) {
      throw new SamlParseError(
        "The assertion is encrypted (EncryptedAssertion). Paste the decrypted assertion from the SP debug log, or disable assertion encryption on a test app.",
      );
    }
  }
  const digest = await sha256Hex(xml);
  const result = inspectSaml(
    {
      profile: "ethena-compliance-saas",
      xml,
      expected_entity_id: opts.expectedEntityId.trim(),
      expected_acs_url: opts.expectedAcsUrl.trim(),
      received_at: opts.evaluateAt,
    },
    `EV-LOCAL-${digest.slice(0, 8).toUpperCase()}`,
  );
  return { ...result, encoding, xml, attributes: extractSamlAttributes(xml), extra: samlExtras(xml), input_sha256: digest };
}

/* Quick broken payloads: deterministic, synthetic (.invalid), generated by the same fixture builder. */

const SNIP_ISSUER = "https://idp.acme-pilot.invalid/saml2/metadata";
const SNIP_ACS = "https://app.onboardbridge.invalid/sso/saml/acs/acme-pilot";

function snippetSpec(over: Partial<SamlFixtureSpec>): SamlFixtureSpec {
  return {
    seed: 20261207,
    issuer: SNIP_ISSUER,
    acsUrl: SNIP_ACS,
    audience: "https://app.onboardbridge.invalid/sso/saml/metadata",
    nameId: "jordan.rivera@acme-pilot.invalid",
    department: "People Operations",
    org: "Acme Pilot",
    certNotBefore: "2025-12-01T00:00:00Z",
    certNotAfter: "2027-12-01T00:00:00Z",
    issueOffsetS: 4,
    receivedAt: DEMO_NOW,
    ...over,
  };
}

export interface SamlSnippet {
  id: string;
  label: string;
  expectedEntityId: string;
  expectedAcsUrl: string;
  evaluateAt: string;
  build: () => string;
}

const toB64 = (s: string) => btoa(String.fromCharCode(...new TextEncoder().encode(s)));

export const SAML_SNIPPETS: SamlSnippet[] = [
  {
    id: "cert-expired",
    label: "Expired signing cert",
    build: () => buildSamlXml(snippetSpec({ seed: 31, certNotBefore: "2024-11-30T00:00:00Z", certNotAfter: "2026-11-30T00:00:00Z" })),
  },
  {
    id: "acs-drift",
    label: "ACS URL drift",
    build: () => buildSamlXml(snippetSpec({ seed: 32, acsUrl: "https://staging.onboardbridge.invalid/sso/saml/acs/acme-pilot" })),
  },
  { id: "clock-skew", label: "Clock skew +7 min", build: () => buildSamlXml(snippetSpec({ seed: 33, issueOffsetS: 421 })) },
  { id: "nameid-missing", label: "Missing NameID", build: () => buildSamlXml(snippetSpec({ seed: 34, nameId: null })) },
  { id: "sha1", label: "SHA-1 signature", build: () => buildSamlXml(snippetSpec({ seed: 35, sha1Signature: true })) },
  { id: "base64", label: "Base64 SAMLResponse", build: () => toB64(buildSamlXml(snippetSpec({ seed: 36 }))) },
].map((s) => ({ ...s, expectedEntityId: SNIP_ISSUER, expectedAcsUrl: SNIP_ACS, evaluateAt: DEMO_NOW }));

/* ================================================================ SCIM */

export type ScimPasteKind = "error" | "user" | "patch" | "list" | "roster";

export interface ScimFinding {
  id: string;
  severity: Status;
  title: string;
  http_status: number | null;
  scim_type: string | null;
  subject: string;
  detail: string;
  remediation: string;
}

export interface ScimPasteResult {
  kind: ScimPasteKind;
  kind_label: string;
  evidence_id: string;
  fault_code: string;
  status: Status;
  findings: ScimFinding[];
  facts: Array<[string, string]>;
  /** The request a fix should replay (User / PatchOp bodies), for cURL and Python outputs. */
  replay: { method: "POST" | "PATCH" | "GET"; path: string; body: unknown | null };
  input_sha256: string;
  roster?: ScimReconcileResult;
}

const SCHEMA = {
  error: "urn:ietf:params:scim:api:messages:2.0:Error",
  user: "urn:ietf:params:scim:schemas:core:2.0:User",
  enterprise: "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User",
  patch: "urn:ietf:params:scim:api:messages:2.0:PatchOp",
  list: "urn:ietf:params:scim:api:messages:2.0:ListResponse",
};

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);
const schemasOf = (o: Obj): string[] => (Array.isArray(o["schemas"]) ? (o["schemas"] as unknown[]).map(String) : []);

export class ScimPasteError extends Error {}

function jsonError(raw: string, e: unknown): ScimPasteError {
  const msg = e instanceof Error ? e.message : String(e);
  const pos = /position (\d+)/.exec(msg);
  const lc = /line (\d+) column (\d+)/.exec(msg);
  let where = "";
  if (lc) where = ` at line ${lc[1]}, column ${lc[2]}`;
  else if (pos?.[1]) {
    const before = raw.slice(0, Number(pos[1]));
    const line = before.split("\n").length;
    where = ` at line ${line}, column ${before.length - before.lastIndexOf("\n")}`;
  }
  return new ScimPasteError(`Not valid JSON${where}. Check for a trailing comma, single quotes, or a truncated paste.`);
}

const SCIM_TYPE_HELP: Record<string, { title: string; remediation: string }> = {
  uniqueness: {
    title: "Uniqueness conflict",
    remediation:
      "GET /Users?filter=externalId eq \"<id>\" (or userName eq) to find the existing account, then PATCH that resource or relink it instead of POSTing a second user.",
  },
  invalidValue: {
    title: "Invalid attribute value",
    remediation: "Fix the attribute named in detail: booleans must be JSON true/false, references must point at existing ids, and required attributes must be non-empty.",
  },
  invalidSyntax: {
    title: "Invalid request syntax",
    remediation: "Send a JSON body whose schemas array lists every schema URN used, with Content-Type application/scim+json.",
  },
  mutability: {
    title: "Read-only attribute modified",
    remediation: "Drop id, meta, and other readOnly or immutable attributes from the body before replaying.",
  },
  noTarget: {
    title: "PATCH path matched nothing",
    remediation: "Include a path on remove operations and make sure its value filter matches an existing member.",
  },
  invalidPath: { title: "Invalid PATCH path", remediation: "Use RFC 7644 attribute paths, e.g. emails[type eq \"work\"].value, with balanced brackets." },
  invalidFilter: { title: "Invalid filter", remediation: "Quote string literals in filters and use supported operators (eq, co, sw, pr)." },
  tooMany: { title: "Too many results", remediation: "Narrow the filter or page with startIndex and count." },
  sensitive: { title: "Sensitive data in URL", remediation: "Move the filter into a POST /.search body instead of the query string." },
  invalidVers: { title: "Version mismatch", remediation: "GET the resource again and retry with the current ETag in If-Match." },
};

function diagnoseError(o: Obj, id: () => string): { findings: ScimFinding[]; facts: Array<[string, string]>; fault: string } {
  const status = Number.parseInt(String(o["status"] ?? ""), 10);
  const scimType = typeof o["scimType"] === "string" ? (o["scimType"] as string) : null;
  const detail = redactPii(typeof o["detail"] === "string" ? (o["detail"] as string) : "(no detail)").text;
  const attr = /'([^']+)'|"([^"]+)"|\b(userName|externalId|emails|manager(?:\.value)?|active|department)\b/.exec(detail);
  const subject = attr ? (attr[1] ?? attr[2] ?? attr[3] ?? "resource") : "resource";
  const help = scimType ? SCIM_TYPE_HELP[scimType] : undefined;
  let title = help?.title ?? `HTTP ${Number.isFinite(status) ? status : "?"} error`;
  let remediation = help?.remediation ?? "Read the detail field, fix the request body, and replay once.";
  let fault = `SCIM_${Number.isFinite(status) ? status : "ERR"}${scimType ? `_${scimType.toUpperCase()}` : ""}`;
  let severity: Status = "block";
  if (status === 409 && (!scimType || scimType === "uniqueness")) {
    title = "409 Duplicate identity (uniqueness)";
    fault = "DUPLICATE_EXTERNAL_ID_409";
    remediation = SCIM_TYPE_HELP["uniqueness"]!.remediation;
  } else if (status === 422 && !help) {
    title = "422 Unprocessable entity";
    remediation = SCIM_TYPE_HELP["invalidValue"]!.remediation;
  } else if (status === 404) {
    title = "404 Resource not found";
    remediation = "The id no longer exists in the SP (deleted or another tenant). Re-run a full sync so the IdP re-creates the mapping.";
  } else if (status === 401 || status === 403) {
    title = `${status} Token rejected`;
    remediation = "Rotate the SCIM bearer token in the IdP provisioning settings and confirm it has write scope.";
  } else if (status === 429) {
    title = "429 Rate limited";
    severity = "warn";
    remediation = "Honor Retry-After and lower the IdP provisioning concurrency; the sync will catch up.";
  } else if (status >= 500) {
    title = `${status} SP server error`;
    severity = "warn";
    remediation = "Transient on the SP side: retry with backoff and attach the request id to a support ticket if it repeats.";
  }
  if (/manager/i.test(detail) && status !== 409) fault = "MISSING_MANAGER_ID";
  return {
    fault,
    facts: [
      ["HTTP status", Number.isFinite(status) ? String(status) : "(missing)"],
      ["scimType", scimType ?? "(none)"],
      ["Attribute", subject],
    ],
    findings: [{ id: id(), severity, title, http_status: Number.isFinite(status) ? status : null, scim_type: scimType, subject, detail, remediation }],
  };
}

function checkUser(u: Obj, id: () => string, label = "User", isResponse = false): ScimFinding[] {
  const out: ScimFinding[] = [];
  const add = (severity: Status, title: string, subject: string, detail: string, remediation: string, http: number | null = 400, scimType: string | null = "invalidValue") =>
    out.push({ id: id(), severity, title, http_status: severity === "block" ? http : null, scim_type: severity === "block" ? scimType : null, subject, detail, remediation });
  const schemas = schemasOf(u);
  if (!schemas.length) add("warn", "schemas array missing", label, "Strict SPs reject a body without schemas (400 invalidSyntax).", `Add "schemas": ["${SCHEMA.user}"].`);
  const userName = typeof u["userName"] === "string" ? (u["userName"] as string).trim() : "";
  if (!userName) add("block", "userName missing", label, "userName is required and must be unique (RFC 7643 section 4.1.1).", "Map userName to the user's work email or HRIS login.");
  if (!("externalId" in u) || u["externalId"] === "" || u["externalId"] === null)
    add("warn", "externalId missing", label, "Without externalId, a rehire or rename creates a second account and the next sync returns 409.", "Map externalId to the immutable HRIS employee id.");
  if ("active" in u && typeof u["active"] !== "boolean")
    add("block", "active is not a boolean", `active = ${JSON.stringify(u["active"])}`, "active must be JSON true or false; string booleans are rejected with 400 invalidValue.", "Send active as a bare boolean (true / false), not a string.");
  const emails = Array.isArray(u["emails"]) ? (u["emails"] as unknown[]).filter(isObj) : [];
  if (!emails.length) add("warn", "No emails", label, "SPs that match on email cannot link this user to an existing account.", "Send one work email with primary: true.");
  const primaries = emails.filter((e) => e["primary"] === true);
  if (primaries.length > 1)
    add("block", "More than one primary email", label, `${primaries.length} emails are marked primary; RFC 7643 allows at most one.`, "Keep primary: true on the work email only.");
  for (const e of emails) {
    const v = typeof e["value"] === "string" ? (e["value"] as string) : "";
    if (!v.includes("@")) add("block", "Malformed email", `emails.value = ${JSON.stringify(v)}`, "Email value has no @ and fails SP validation.", "Fix the source email in the HRIS.");
  }
  const primary = (primaries[0] ?? emails[0])?.["value"];
  if (userName && typeof primary === "string" && primary.includes("@") && userName.includes("@") && userName.toLowerCase() !== primary.toLowerCase())
    add("warn", "userName differs from primary email", label, `userName ${redactPii(userName).text} and primary email ${redactPii(primary).text} disagree; SPs that match on email will create a duplicate.`, "Align userName with the primary work email, or match on externalId.");
  const ent = u[SCHEMA.enterprise];
  if (isObj(ent)) {
    if (schemas.length && !schemas.includes(SCHEMA.enterprise))
      add("block", "Enterprise extension not declared", label, "The body uses the enterprise extension but schemas does not list it (400 invalidSyntax).", `Append "${SCHEMA.enterprise}" to schemas.`, 400, "invalidSyntax");
    const mgr = ent["manager"];
    if (typeof mgr === "string")
      add("block", "manager is a string", "manager", "manager must be a complex attribute { \"value\": \"<id>\" }, not a bare string.", "Send manager as { \"value\": \"<manager employee id>\" }.");
    else if (mgr === undefined || (isObj(mgr) && !mgr["value"]))
      add("warn", "Missing manager id", "manager.value", "Manager approvals and escalations cannot route without manager.value.", "Populate manager_id in the HRIS, or flag the record as top level.");
    if (!ent["department"]) add("warn", "Missing department", "department", "No department, so no group or curriculum can be assigned.", "Populate department in the HRIS and map it to a SCIM group.");
  }
  if ("id" in u && !isResponse) add("warn", "id sent in body", "id", "id is readOnly and assigned by the SP; strict SPs reject it with 400 mutability on POST.", "Drop id from POST bodies.");
  return out;
}

function checkPatch(p: Obj, id: () => string): ScimFinding[] {
  const out: ScimFinding[] = [];
  const add = (severity: Status, title: string, subject: string, detail: string, remediation: string, scimType: string | null) =>
    out.push({ id: id(), severity, title, http_status: severity === "block" ? 400 : null, scim_type: severity === "block" ? scimType : null, subject, detail, remediation });
  if (!schemasOf(p).includes(SCHEMA.patch))
    add("block", "PatchOp schema missing", "schemas", "PATCH bodies must declare the PatchOp message schema.", `Set "schemas": ["${SCHEMA.patch}"].`, "invalidSyntax");
  const ops = Array.isArray(p["Operations"]) ? (p["Operations"] as unknown[]) : null;
  if (!ops?.length) {
    add("block", "No Operations", "Operations", "The PatchOp has no Operations array, so the SP has nothing to apply.", "Add at least one { op, path, value } operation.", "invalidSyntax");
    return out;
  }
  ops.forEach((raw, i) => {
    const subj = `Operations[${i}]`;
    if (!isObj(raw)) return add("block", "Operation is not an object", subj, "Each operation must be a JSON object.", "Wrap the operation in { }.", "invalidSyntax");
    const op = String(raw["op"] ?? "");
    const path = typeof raw["path"] === "string" ? (raw["path"] as string) : "";
    if (!["add", "remove", "replace"].includes(op.toLowerCase()))
      add("block", `Unknown op "${op}"`, subj, "op must be add, remove, or replace.", "Use one of the three RFC 7644 operations.", "invalidSyntax");
    else if (op !== op.toLowerCase())
      add("warn", `Capitalized op "${op}"`, subj, "Some IdPs send capitalized ops; strict SPs reject anything but lowercase.", `Normalize op to "${op.toLowerCase()}" in a request transform.`, null);
    if (op.toLowerCase() === "remove" && !path)
      add("block", "remove without path", subj, "RFC 7644 section 3.5.2.2: a remove with no path fails with 400 noTarget.", "Add a path such as members[value eq \"<id>\"].", "noTarget");
    if (path && (path.split("[").length !== path.split("]").length))
      add("block", "Unbalanced path filter", `${subj}.path`, `Path ${path} has unbalanced brackets.`, "Close the value filter bracket.", "invalidPath");
    if (["add", "replace"].includes(op.toLowerCase()) && !("value" in raw))
      add("block", `${op} without value`, subj, "add and replace operations require a value.", "Include the new value.", "invalidValue");
    const v = raw["value"];
    const activeStr = (path.toLowerCase() === "active" && typeof v === "string") || (isObj(v) && typeof v["active"] === "string");
    if (activeStr)
      add("block", "active sent as a string", subj, `active = ${JSON.stringify(path.toLowerCase() === "active" ? v : (v as Obj)["active"])}; string booleans are rejected with 400 invalidValue.`, "Send active as JSON true / false (a known IdP quirk; add a value transform).", "invalidValue");
  });
  return out;
}

export async function diagnoseScimJson(raw: string): Promise<ScimPasteResult> {
  const text = raw.trim();
  if (!text) throw new ScimPasteError("Paste a SCIM JSON body first: an Error response, User, PatchOp, ListResponse, or roster snapshot.");
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch (e) {
    throw jsonError(text, e);
  }
  if (!isObj(parsed)) throw new ScimPasteError("Expected a JSON object at the top level.");
  const digest = await sha256Hex(text);
  const evidence = `EV-LOCAL-${digest.slice(0, 8).toUpperCase()}`;
  let n = 0;
  const id = () => `${evidence}-F${String(++n).padStart(2, "0")}`;
  const schemas = schemasOf(parsed);
  const base = { evidence_id: evidence, input_sha256: digest };
  const finish = (r: Omit<ScimPasteResult, "status" | "evidence_id" | "input_sha256">): ScimPasteResult => ({
    ...r,
    ...base,
    status: r.findings.some((f) => f.severity === "block") ? "block" : r.findings.length ? "warn" : "pass",
  });

  if (schemas.includes(SCHEMA.error) || ("status" in parsed && ("scimType" in parsed || "detail" in parsed))) {
    const d = diagnoseError(parsed, id);
    return finish({ kind: "error", kind_label: "SCIM Error response", fault_code: d.fault, findings: d.findings, facts: d.facts, replay: { method: "GET", path: "/Users?filter=externalId%20eq%20%22<id>%22", body: null } });
  }
  if (schemas.includes(SCHEMA.patch) || Array.isArray(parsed["Operations"])) {
    const findings = checkPatch(parsed, id);
    const ops = Array.isArray(parsed["Operations"]) ? parsed["Operations"].length : 0;
    return finish({
      kind: "patch",
      kind_label: "PatchOp request",
      fault_code: findings.find((f) => f.severity === "block")?.scim_type ? `SCIM_400_${findings.find((f) => f.severity === "block")!.scim_type!.toUpperCase()}` : findings.length ? "SCIM_PATCH_WARN" : "SCIM_OK",
      findings,
      facts: [["Operations", String(ops)], ["Schema", schemas.includes(SCHEMA.patch) ? "PatchOp" : "(missing)"]],
      replay: { method: "PATCH", path: "/Users/<id>", body: parsed },
    });
  }
  if (schemas.includes(SCHEMA.list) || Array.isArray(parsed["Resources"])) {
    const resources = (Array.isArray(parsed["Resources"]) ? parsed["Resources"] : []).filter(isObj);
    const findings: ScimFinding[] = [];
    resources.forEach((r, i) => findings.push(...checkUser(r, id, `Resources[${i}]`, true)));
    const seen = new Map<string, number[]>();
    resources.forEach((r, i) => {
      const k = typeof r["externalId"] === "string" ? (r["externalId"] as string) : "";
      if (k) seen.set(k, [...(seen.get(k) ?? []), i]);
    });
    for (const [ext, idx] of seen)
      if (idx.length > 1)
        findings.unshift({
          id: id(),
          severity: "block",
          title: "409 Duplicate externalId",
          http_status: 409,
          scim_type: "uniqueness",
          subject: ext,
          detail: `Resources ${idx.join(", ")} share externalId ${ext}; the next POST or PUT for this identity returns 409 uniqueness.`,
          remediation: "Keep the account matching the HRIS email, PATCH the other to active=false, and clear its externalId before re-running sync.",
        });
    return finish({
      kind: "list",
      kind_label: "ListResponse",
      fault_code: findings.some((f) => f.http_status === 409) ? "DUPLICATE_EXTERNAL_ID_409" : findings.length ? "SCIM_LIST_WARN" : "SCIM_OK",
      findings,
      facts: [["Resources", String(resources.length)], ["totalResults", String(parsed["totalResults"] ?? "(missing)")]],
      replay: { method: "GET", path: "/Users?startIndex=1&count=100", body: null },
    });
  }
  if (Array.isArray(parsed["hris_roster"]) && Array.isArray(parsed["scim_users"]) && Array.isArray(parsed["scim_groups"])) {
    const req = { ...(parsed as unknown as Omit<ScimReconcileRequest, "profile">), profile: "ethena-compliance-saas" as const };
    const roster = reconcileScim({ ...req, department_groups: req.department_groups ?? {} }, evidence);
    return finish({
      kind: "roster",
      kind_label: "Roster snapshot",
      fault_code: roster.fault_code,
      findings: roster.conflicts.map((c) => ({ id: c.id, severity: c.severity, title: c.title, http_status: c.http_status, scim_type: c.http_status === 409 ? "uniqueness" : null, subject: c.subject, detail: c.detail, remediation: c.remediation })),
      facts: [["HRIS records", String(roster.summary.hris_records)], ["SCIM users", String(roster.summary.scim_users)], ["Groups", String(roster.summary.scim_groups)]],
      replay: { method: "GET", path: "/Users?startIndex=1&count=100", body: null },
      roster,
    });
  }
  if (schemas.includes(SCHEMA.user) || "userName" in parsed || "emails" in parsed) {
    const findings = checkUser(parsed, id);
    const block = findings.find((f) => f.severity === "block");
    const fault = block ? `SCIM_400_${(block.scim_type ?? "INVALIDVALUE").toUpperCase()}` : findings.find((f) => f.title === "Missing manager id") ? "MISSING_MANAGER_ID" : findings.find((f) => f.title === "Missing department") ? "MISSING_DEPARTMENT" : findings.length ? "SCIM_USER_WARN" : "SCIM_OK";
    return finish({
      kind: "user",
      kind_label: "User resource",
      fault_code: fault,
      findings,
      facts: [["userName", redactPii(String(parsed["userName"] ?? "(missing)")).text], ["externalId", String(parsed["externalId"] ?? "(missing)")], ["active", JSON.stringify(parsed["active"] ?? null)]],
      replay: { method: "POST", path: "/Users", body: parsed },
    });
  }
  throw new ScimPasteError("Unrecognized SCIM JSON. Expected an Error response, User resource, PatchOp, ListResponse, or roster snapshot.");
}

export interface ScimSnippet {
  id: string;
  label: string;
  json: string;
}

const j = (o: unknown) => JSON.stringify(o, null, 2);

export const SCIM_SNIPPETS: ScimSnippet[] = [
  {
    id: "409",
    label: "409 uniqueness",
    json: j({ schemas: [SCHEMA.error], status: "409", scimType: "uniqueness", detail: "User with externalId 'W-20431' already exists (userName jordan.rivera@acme-pilot.invalid)." }),
  },
  {
    id: "422",
    label: "422 manager reference",
    json: j({ schemas: [SCHEMA.error], status: "422", scimType: "invalidValue", detail: `Attribute '${SCHEMA.enterprise}:manager.value' references unknown user 'W-19977'.` }),
  },
  {
    id: "patch-string-bool",
    label: "PatchOp string boolean",
    json: j({ schemas: [SCHEMA.patch], Operations: [{ op: "Replace", path: "active", value: "False" }, { op: "remove" }] }),
  },
  {
    id: "user",
    label: "User with 4 defects",
    json: j({
      schemas: [SCHEMA.user],
      userName: "jordan.rivera@acme-pilot.invalid",
      active: "true",
      emails: [
        { value: "jordan.rivera@acme-pilot.invalid", type: "work", primary: true },
        { value: "j.rivera@acme-pilot.invalid", type: "home", primary: true },
      ],
      [SCHEMA.enterprise]: { manager: "W-19977", department: "People Operations" },
    }),
  },
  {
    id: "list",
    label: "ListResponse duplicate",
    json: j({
      schemas: [SCHEMA.list],
      totalResults: 2,
      Resources: [
        { schemas: [SCHEMA.user], id: "u-71a", externalId: "W-20431", userName: "jordan.rivera@acme-pilot.invalid", active: true, emails: [{ value: "jordan.rivera@acme-pilot.invalid", primary: true }] },
        { schemas: [SCHEMA.user], id: "u-93c", externalId: "W-20431", userName: "jrivera@acme-pilot.invalid", active: true, emails: [{ value: "jrivera@acme-pilot.invalid", primary: true }] },
      ],
    }),
  },
];
