// SAML 2.0 assertion fixture builder and deterministic white-box inspector.

import { buildSyntheticCertificate, parseCertificate, type ParsedCertificate } from "./asn1";
import { base64ToBytes, bytesToBase64, mulberry32 } from "./crypto";
import { redactPii } from "./redact";
import type { SamlCheck, SamlCheckId, SamlFaultCode, SamlInspectRequest, SamlInspectResult, Status } from "./types";

export const DEMO_NOW = "2026-12-07T15:00:00Z";
export const MAX_SKEW_S = 300;

const NS_ASSERTION = "urn:oasis:names:tc:SAML:2.0:assertion";
const NS_DSIG = "http://www.w3.org/2000/09/xmldsig#";
const ALG_RSA_SHA256 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
const ALG_RSA_SHA1 = "http://www.w3.org/2000/09/xmldsig#rsa-sha1";

export interface SamlFixtureSpec {
  seed: number;
  issuer: string;
  acsUrl: string;
  audience: string;
  nameId: string | null;
  department: string;
  org: string;
  certNotBefore: string;
  certNotAfter: string;
  /** Offset of the IdP IssueInstant relative to the SP receive time, in seconds. */
  issueOffsetS: number;
  receivedAt: string;
  destinationOverride?: string;
  sha1Signature?: boolean;
  danglingReference?: boolean;
  /** NameID@Format URN; defaults to emailAddress. */
  nameIdFormat?: string;
}

export const NAMEID_EMAIL = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress";
export const NAMEID_UNSPECIFIED = "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified";

function wrap64(s: string): string {
  return s.replace(/(.{64})/g, "$1\n          ").trimEnd();
}

function iso(ms: number): string {
  return new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");
}

export function buildSamlXml(spec: SamlFixtureSpec): string {
  const rand = mulberry32(spec.seed);
  const hex = (n: number) => Array.from({ length: n }, () => Math.floor(rand() * 16).toString(16)).join("");
  const b64 = (n: number) => bytesToBase64(new Uint8Array(Array.from({ length: n }, () => Math.floor(rand() * 256))));
  const received = Date.parse(spec.receivedAt);
  const issue = received + spec.issueOffsetS * 1000;
  const respId = `_resp-${hex(16)}`;
  const assertId = `_assert-${hex(16)}`;
  const cert = buildSyntheticCertificate({
    subjectCn: spec.issuer.replace(/^https?:\/\//, "").split("/")[0] ?? "idp.invalid",
    issuerCn: `${spec.org} Synthetic Signing CA`,
    org: spec.org,
    notBefore: spec.certNotBefore,
    notAfter: spec.certNotAfter,
    serialSeed: spec.seed + 7,
    sha1: spec.sha1Signature,
  });
  const sigAlg = spec.sha1Signature ? ALG_RSA_SHA1 : ALG_RSA_SHA256;
  const refUri = spec.danglingReference ? `#_assert-${hex(16)}` : `#${assertId}`;
  const destination = spec.destinationOverride ?? spec.acsUrl;
  const nameIdXml =
    spec.nameId === null
      ? ""
      : `\n      <saml:NameID Format="${spec.nameIdFormat ?? NAMEID_EMAIL}">${spec.nameId}</saml:NameID>`;
  return `<?xml version="1.0" encoding="UTF-8"?>
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="${NS_ASSERTION}"
    ID="${respId}" Version="2.0" IssueInstant="${iso(issue)}"
    Destination="${destination}">
  <saml:Issuer>${spec.issuer}</saml:Issuer>
  <samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>
  <saml:Assertion ID="${assertId}" Version="2.0" IssueInstant="${iso(issue)}">
    <saml:Issuer>${spec.issuer}</saml:Issuer>
    <ds:Signature xmlns:ds="${NS_DSIG}">
      <ds:SignedInfo>
        <ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
        <ds:SignatureMethod Algorithm="${sigAlg}"/>
        <ds:Reference URI="${refUri}">
          <ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>
          <ds:DigestValue>${b64(32)}</ds:DigestValue>
        </ds:Reference>
      </ds:SignedInfo>
      <ds:SignatureValue>${wrap64(b64(96))}</ds:SignatureValue>
      <ds:KeyInfo>
        <ds:X509Data>
          <ds:X509Certificate>${wrap64(bytesToBase64(cert))}</ds:X509Certificate>
        </ds:X509Data>
      </ds:KeyInfo>
    </ds:Signature>
    <saml:Subject>${nameIdXml}
      <saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">
        <saml:SubjectConfirmationData Recipient="${spec.acsUrl}" NotOnOrAfter="${iso(issue + 300_000)}"/>
      </saml:SubjectConfirmation>
    </saml:Subject>
    <saml:Conditions NotBefore="${iso(issue - 30_000)}" NotOnOrAfter="${iso(issue + 300_000)}">
      <saml:AudienceRestriction><saml:Audience>${spec.audience}</saml:Audience></saml:AudienceRestriction>
    </saml:Conditions>
    <saml:AuthnStatement AuthnInstant="${iso(issue)}" SessionNotOnOrAfter="${iso(issue + 8 * 3600_000)}">
      <saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef></saml:AuthnContext>
    </saml:AuthnStatement>
    <saml:AttributeStatement>
      <saml:Attribute Name="department"><saml:AttributeValue>${spec.department}</saml:AttributeValue></saml:Attribute>
    </saml:AttributeStatement>
  </saml:Assertion>
</samlp:Response>`;
}

/* ---------------- Inspector ---------------- */

function firstByLocalName(root: Document | Element, ns: string, local: string): Element | null {
  const list = root.getElementsByTagNameNS(ns, local);
  return list.length ? (list[0] ?? null) : null;
}

const CHECK_LABELS: Record<SamlCheckId, string> = {
  entity_id: "IdP Entity ID",
  acs_url: "ACS URL",
  cert_expiry: "X.509 Cert Expiry",
  name_id: "NameID",
  clock_skew: "Clock Skew ≤ 300s",
  signature: "Signature",
};

const FAULT_BY_CHECK: Record<SamlCheckId, SamlFaultCode> = {
  cert_expiry: "CERT_EXPIRED",
  signature: "SIGNATURE_INVALID",
  entity_id: "ENTITY_ID_MISMATCH",
  acs_url: "ACS_URL_DRIFT",
  clock_skew: "CLOCK_SKEW_EXCEEDED",
  name_id: "NAMEID_MISSING",
};

const FAULT_PRIORITY: SamlCheckId[] = ["cert_expiry", "signature", "entity_id", "acs_url", "clock_skew", "name_id"];

export const SAML_REMEDIATION: Record<SamlFaultCode, string[]> = {
  SAML_OK: [
    "No blocking findings. Keep the current IdP metadata pinned and schedule the next certificate rotation 30 days before expiry.",
  ],
  CERT_EXPIRED: [
    "In the IdP admin console, generate a new SAML signing certificate (SHA-256, 2048-bit or larger) for this app.",
    "Upload the new certificate (or refreshed IdP metadata XML) to the service-provider SSO settings before activating it.",
    "Activate the new certificate in the IdP, then run a test sign-in with a pilot user and re-inspect the assertion.",
    "Add a calendar reminder 30 days before the new NotAfter date to avoid a repeat outage.",
  ],
  SIGNATURE_INVALID: [
    "Switch the IdP signing algorithm to RSA-SHA256; SHA-1 signatures are rejected by policy.",
    "Ensure the signature Reference URI points at the signed Assertion ID (sign the Assertion, not only the Response).",
    "Re-export IdP metadata after the change and re-run the inspector against a fresh assertion.",
  ],
  ENTITY_ID_MISMATCH: [
    "Compare the IdP Issuer value with the Entity ID configured in the service-provider SSO settings. They must match exactly, including scheme and trailing path.",
    "If the customer re-created the IdP app, import the new IdP metadata so the Entity ID updates in one step.",
    "Re-run a test sign-in and confirm the Issuer check passes.",
  ],
  ACS_URL_DRIFT: [
    "Update the Reply / ACS URL in the IdP app to the exact service-provider ACS URL shown as Expected.",
    "Remove stale ACS URLs left over from a previous environment so the IdP stops defaulting to them.",
    "Re-run a test sign-in and confirm both Destination and Recipient match.",
  ],
  CLOCK_SKEW_EXCEEDED: [
    "Ask the customer to confirm NTP time sync on the IdP host (or on-prem federation server); drift above 300 seconds is rejected.",
    "Do not widen the SP tolerance window beyond 300 seconds. Fix the clock source instead.",
    "Re-issue a fresh assertion after the clock is corrected and re-inspect the IssueInstant delta.",
  ],
  NAMEID_MISSING: [
    "Configure the IdP app to send NameID in emailAddress format mapped to the user's work email.",
    "Confirm the attribute mapping is applied to all assigned groups, not only admins.",
    "Re-run a test sign-in and confirm the NameID check passes.",
  ],
};

function check(id: SamlCheckId, status: Status, expected: string, observed: string, detail: string): SamlCheck {
  return { id, label: CHECK_LABELS[id], status, expected, observed, detail };
}

export class SamlParseError extends Error {}

export function inspectSaml(req: SamlInspectRequest, evidenceId: string): SamlInspectResult {
  const doc = new DOMParser().parseFromString(req.xml, "application/xml");
  if (doc.getElementsByTagName("parsererror").length > 0 || !doc.documentElement) {
    throw new SamlParseError("The pasted XML is not well-formed. Check for a truncated paste or unescaped characters.");
  }
  const receivedAt = req.received_at ?? DEMO_NOW;
  const receivedMs = Date.parse(receivedAt);
  const response = doc.documentElement;
  const assertion = firstByLocalName(doc, NS_ASSERTION, "Assertion");
  if (!assertion) throw new SamlParseError("No <saml:Assertion> element was found in the pasted XML.");

  const checks: SamlCheck[] = [];
  const metadata: Record<string, string> = {};

  // 1. Entity ID (IdP Issuer)
  const issuer = firstByLocalName(assertion, NS_ASSERTION, "Issuer")?.textContent?.trim() ?? "";
  metadata["Issuer"] = issuer || "(none)";
  checks.push(
    issuer === req.expected_entity_id
      ? check("entity_id", "pass", req.expected_entity_id, issuer, "Issuer matches the configured IdP Entity ID.")
      : check(
          "entity_id",
          "block",
          req.expected_entity_id,
          issuer || "(missing)",
          "Issuer does not match the configured IdP Entity ID; the SP will reject this assertion.",
        ),
  );

  // 2. ACS URL (Response Destination + SubjectConfirmationData Recipient)
  const destination = response.getAttribute("Destination") ?? "";
  const scd = firstByLocalName(assertion, NS_ASSERTION, "SubjectConfirmationData");
  const recipient = scd?.getAttribute("Recipient") ?? "";
  metadata["Destination"] = destination || "(none)";
  metadata["Recipient"] = recipient || "(none)";
  const acsOk = destination === req.expected_acs_url && recipient === req.expected_acs_url;
  checks.push(
    acsOk
      ? check("acs_url", "pass", req.expected_acs_url, destination, "Destination and Recipient both match the ACS URL.")
      : check(
          "acs_url",
          "block",
          req.expected_acs_url,
          destination !== req.expected_acs_url ? destination || "(missing)" : recipient || "(missing)",
          "The IdP is posting to a different Assertion Consumer Service URL than the SP expects.",
        ),
  );

  // 3. X.509 certificate expiry (real DER parse)
  const certText = firstByLocalName(assertion, NS_DSIG, "X509Certificate")?.textContent ?? "";
  let cert: ParsedCertificate | null = null;
  try {
    cert = certText ? parseCertificate(base64ToBytes(certText)) : null;
  } catch {
    cert = null;
  }
  if (!cert) {
    checks.push(check("cert_expiry", "block", "Valid DER X.509", "(unparseable)", "Signing certificate is missing or not valid DER."));
  } else {
    const daysLeft = Math.floor((Date.parse(cert.notAfter) - receivedMs) / 86_400_000);
    metadata["Cert Subject CN"] = cert.subject["CN"] ?? "(none)";
    metadata["Cert Issuer CN"] = cert.issuer["CN"] ?? "(none)";
    metadata["Cert Not Before"] = cert.notBefore.replace(".000Z", "Z");
    metadata["Cert Not After"] = cert.notAfter.replace(".000Z", "Z");
    metadata["Cert Days Remaining"] = String(daysLeft);
    metadata["Cert Serial"] = cert.serialHex.slice(0, 23);
    const expired = Date.parse(cert.notAfter) < receivedMs;
    const notYet = Date.parse(cert.notBefore) > receivedMs;
    checks.push(
      expired || notYet
        ? check(
            "cert_expiry",
            "block",
            `NotAfter > ${receivedAt}`,
            cert.notAfter.replace(".000Z", "Z"),
            expired
              ? `Signing certificate expired ${Math.abs(daysLeft)} day(s) before this assertion was received.`
              : "Signing certificate is not yet valid.",
          )
        : check(
            "cert_expiry",
            daysLeft <= 30 ? "warn" : "pass",
            `NotAfter > ${receivedAt}`,
            cert.notAfter.replace(".000Z", "Z"),
            daysLeft <= 30
              ? `Certificate valid but expires in ${daysLeft} day(s); schedule rotation now.`
              : `Certificate valid for ${daysLeft} more days.`,
          ),
    );
  }

  // 4. NameID
  const nameIdEl = firstByLocalName(assertion, NS_ASSERTION, "NameID");
  const nameId = nameIdEl?.textContent?.trim() ?? "";
  metadata["NameID"] = nameId ? redactPii(nameId).text : "(missing)";
  metadata["NameID Format"] = nameIdEl?.getAttribute("Format")?.split(":").pop() ?? "(none)";
  checks.push(
    nameId
      ? check("name_id", "pass", "Non-empty NameID", redactPii(nameId).text, "Subject NameID present.")
      : check("name_id", "block", "Non-empty NameID", "(missing)", "Assertion has no Subject NameID; the SP cannot map the user."),
  );

  // 5. Clock skew
  const issueInstant = assertion.getAttribute("IssueInstant") ?? response.getAttribute("IssueInstant") ?? "";
  const skewS = issueInstant ? Math.round((Date.parse(issueInstant) - receivedMs) / 1000) : NaN;
  metadata["IssueInstant"] = issueInstant || "(none)";
  metadata["Received At"] = receivedAt;
  metadata["Clock Skew (s)"] = Number.isFinite(skewS) ? (skewS > 0 ? `+${skewS}` : String(skewS)) : "(none)";
  checks.push(
    Number.isFinite(skewS) && Math.abs(skewS) <= MAX_SKEW_S
      ? check("clock_skew", "pass", `|Δ| ≤ ${MAX_SKEW_S}s`, `${skewS}s`, "IdP and SP clocks agree within tolerance.")
      : check(
          "clock_skew",
          "block",
          `|Δ| ≤ ${MAX_SKEW_S}s`,
          Number.isFinite(skewS) ? `${skewS > 0 ? "+" : ""}${skewS}s` : "(no IssueInstant)",
          skewS > 0
            ? "IdP clock runs ahead of the SP beyond the 300-second tolerance; NotBefore lands in the future."
            : "IdP clock runs behind the SP beyond the 300-second tolerance; the assertion looks stale on arrival.",
        ),
  );

  // 6. Signature (structural: algorithm, reference binding, digest + value present)
  const sig = firstByLocalName(assertion, NS_DSIG, "Signature");
  const sigAlg = sig ? (firstByLocalName(sig, NS_DSIG, "SignatureMethod")?.getAttribute("Algorithm") ?? "") : "";
  const refUri = sig ? (firstByLocalName(sig, NS_DSIG, "Reference")?.getAttribute("URI") ?? "") : "";
  const digest = sig ? (firstByLocalName(sig, NS_DSIG, "DigestValue")?.textContent?.trim() ?? "") : "";
  const sigValue = sig ? (firstByLocalName(sig, NS_DSIG, "SignatureValue")?.textContent?.trim() ?? "") : "";
  const assertionId = assertion.getAttribute("ID") ?? "";
  metadata["Assertion ID"] = assertionId || "(none)";
  metadata["Signature Alg"] = sigAlg ? (sigAlg.split("#").pop() ?? sigAlg) : "(none)";
  const sigProblems: string[] = [];
  if (!sig) sigProblems.push("no ds:Signature on the Assertion");
  else {
    if (sigAlg !== ALG_RSA_SHA256) sigProblems.push(`algorithm ${sigAlg.split("#").pop() || "(missing)"} is not rsa-sha256`);
    if (refUri !== `#${assertionId}`) sigProblems.push("Reference URI does not point at the Assertion ID");
    if (!digest || !sigValue) sigProblems.push("DigestValue or SignatureValue is empty");
  }
  checks.push(
    sigProblems.length === 0
      ? check("signature", "pass", "rsa-sha256, bound to Assertion", "rsa-sha256 → " + refUri, "Structural signature checks passed.")
      : check("signature", "block", "rsa-sha256, bound to Assertion", sigProblems[0] ?? "", `Signature rejected: ${sigProblems.join("; ")}.`),
  );

  const blocking = FAULT_PRIORITY.find((id) => checks.find((c) => c.id === id)?.status === "block");
  const fault: SamlFaultCode = blocking ? FAULT_BY_CHECK[blocking] : "SAML_OK";
  const hasWarn = checks.some((c) => c.status === "warn");
  const redacted = redactPii(req.xml);
  return {
    evidence_id: evidenceId,
    fault_code: fault,
    status: blocking ? "block" : hasWarn ? "warn" : "pass",
    confidence: blocking ? 0.97 : 0.95,
    checks,
    metadata,
    remediation: SAML_REMEDIATION[fault],
    pii_redactions: redacted.count,
    redacted_xml: redacted.text,
  };
}

/* ---------------- Security smells (structural, pre-crypto) ---------------- */

export const NS_PROTOCOL = "urn:oasis:names:tc:SAML:2.0:protocol";
export { NS_ASSERTION, NS_DSIG };

export type SamlSecurityCode = "SAMLSTORM_COMMENT_INJECTION" | "XSW_SIGNATURE_WRAPPING" | "DOCTYPE_DECLARED";

export interface SamlSecurityFinding {
  code: SamlSecurityCode;
  cve: string | null;
  title: string;
  node: string;
  detail: string;
}

/** Browser-agnostic well-formedness probe (Chromium and Firefox emit parsererror differently). */
export function isParserError(doc: Document): boolean {
  if (!doc.documentElement) return true;
  if (doc.getElementsByTagName("parsererror").length > 0) return true;
  if (doc.getElementsByTagNameNS("http://www.mozilla.org/newlayout/xml/parsererror.xml", "parsererror").length > 0) return true;
  return doc.documentElement.localName === "parsererror";
}

export function parseSamlXml(xml: string): Document {
  const doc = new DOMParser().parseFromString(xml, "application/xml");
  if (isParserError(doc)) {
    throw new SamlParseError("The pasted XML is not well-formed. Check for a truncated paste or unescaped characters.");
  }
  return doc;
}

function commentsInside(el: Element): string[] {
  const doc = el.ownerDocument;
  const walker = doc.createTreeWalker(el, NodeFilter.SHOW_COMMENT);
  const out: string[] = [];
  for (let n = walker.nextNode(); n; n = walker.nextNode()) out.push(n.nodeValue ?? "");
  return out;
}

/**
 * SAMLStorm (CVE-2025-29775, CERT/CC VU#475445): an XML comment inside SignedInfo, DigestValue,
 * or NameID makes some parsers read only the text before the comment while the digest covers
 * the full canonical form. XSW (CVE-2025-25292): extra Assertion elements, more than one
 * Reference in SignedInfo, or a Reference@URI that does not point at the signed parent.
 */
export function scanSamlSecurity(doc: Document): SamlSecurityFinding[] {
  const out: SamlSecurityFinding[] = [];
  const targets: Array<[string, string, string]> = [
    [NS_DSIG, "SignedInfo", "ds:SignedInfo"],
    [NS_DSIG, "DigestValue", "ds:DigestValue"],
    [NS_ASSERTION, "NameID", "saml:NameID"],
  ];
  for (const [ns, local, label] of targets) {
    for (const el of Array.from(doc.getElementsByTagNameNS(ns, local))) {
      // A comment inside DigestValue also lives inside SignedInfo; report the innermost node only.
      if (local === "SignedInfo" && Array.from(el.getElementsByTagNameNS(NS_DSIG, "DigestValue")).some((d) => commentsInside(d).length > 0)) continue;
      const comments = commentsInside(el);
      if (comments.length > 0) {
        out.push({
          code: "SAMLSTORM_COMMENT_INJECTION",
          cve: "CVE-2025-29775",
          title: `XML comment inside ${label}`,
          node: label,
          detail: `${comments.length} comment node(s) found inside ${label}. Parsers that read only the first text node would see a truncated value while the signature digest still validates (SAMLStorm, CERT/CC VU#475445).`,
        });
      }
    }
  }
  const assertions = doc.getElementsByTagNameNS(NS_ASSERTION, "Assertion");
  if (assertions.length > 1) {
    out.push({
      code: "XSW_SIGNATURE_WRAPPING",
      cve: "CVE-2025-25292",
      title: `${assertions.length} Assertion elements in one Response`,
      node: "saml:Assertion",
      detail: "A Response must carry exactly one Assertion. A second, unsigned Assertion is the classic XML Signature Wrapping shape: the signature validates one node while the SP consumes another.",
    });
  }
  for (const signedInfo of Array.from(doc.getElementsByTagNameNS(NS_DSIG, "SignedInfo"))) {
    const refs = Array.from(signedInfo.getElementsByTagNameNS(NS_DSIG, "Reference"));
    if (refs.length > 1) {
      out.push({
        code: "XSW_SIGNATURE_WRAPPING",
        cve: "CVE-2025-25292",
        title: `${refs.length} Reference elements in one SignedInfo`,
        node: "ds:Reference",
        detail: "SignedInfo must reference exactly one element (the enclosing Assertion or Response). Multiple references let an attacker sign one subtree and smuggle another.",
      });
    }
    const signature = signedInfo.parentElement;
    const signedParent = signature?.parentElement ?? null;
    const parentId = signedParent?.getAttribute("ID") ?? "";
    for (const ref of refs.slice(0, 1)) {
      const uri = ref.getAttribute("URI") ?? "";
      if (uri !== `#${parentId}`) {
        out.push({
          code: "XSW_SIGNATURE_WRAPPING",
          cve: "CVE-2025-25292",
          title: "Reference@URI does not match the signed parent",
          node: "ds:Reference",
          detail: `Reference URI ${uri || "(empty)"} does not equal #${parentId || "(no ID)"} on the element that encloses the Signature, so the signed bytes and the consumed bytes can differ.`,
        });
      }
    }
  }
  if (doc.doctype) {
    out.push({
      code: "DOCTYPE_DECLARED",
      cve: null,
      title: "DOCTYPE declared in a SAML message",
      node: "!DOCTYPE",
      detail: "SAML messages never need a DTD. Entity declarations enable XXE and billion-laughs expansion; the server-side parser rejects any DOCTYPE outright.",
    });
  }
  return out;
}

/* ---------------- Extended structural checks (display layer) ---------------- */

export interface SamlStructuralCheck {
  key: string;
  label: string;
  status: Status;
  expected: string;
  observed: string;
  detail: string;
}

const ISO_UTC = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$/;

export function structuralChecks(doc: Document, opts: { expectedAudience: string; evaluateAt: string }): SamlStructuralCheck[] {
  const out: SamlStructuralCheck[] = [];
  const now = Date.parse(opts.evaluateAt);
  const one = (ns: string, local: string) => doc.getElementsByTagNameNS(ns, local)[0] ?? null;

  const audience = one(NS_ASSERTION, "Audience")?.textContent?.trim() ?? "";
  out.push({
    key: "audience",
    label: "Audience",
    status: !audience ? "block" : !opts.expectedAudience || audience === opts.expectedAudience ? "pass" : "block",
    expected: opts.expectedAudience || "(any)",
    observed: audience || "(missing)",
    detail: !audience
      ? "No AudienceRestriction: the assertion could be replayed against any SP."
      : audience === opts.expectedAudience || !opts.expectedAudience
        ? "AudienceRestriction names this SP."
        : "AudienceRestriction names a different SP entity ID; the SP must reject it.",
  });

  const nameId = one(NS_ASSERTION, "NameID");
  const format = nameId?.getAttribute("Format") ?? "";
  const unspecified = format === NAMEID_UNSPECIFIED || format === "";
  out.push({
    key: "nameid_format",
    label: "NameID Format",
    status: !nameId ? "block" : format === NAMEID_EMAIL ? "pass" : unspecified ? "block" : "warn",
    expected: "emailAddress",
    observed: nameId ? format.split(":").pop() || "(none)" : "(no NameID)",
    detail: !nameId
      ? "No NameID element to evaluate."
      : format === NAMEID_EMAIL
        ? "NameID format is emailAddress, matching the SP user lookup."
        : unspecified
          ? "Format is unspecified: the Okta app wizard default. The SP looks users up by email, so set Name ID format to EmailAddress in the IdP app."
          : `Format ${format.split(":").pop()} is accepted only if the SP maps that identifier.`,
  });

  const cond = one(NS_ASSERTION, "Conditions");
  const nb = cond?.getAttribute("NotBefore") ?? "";
  const noa = cond?.getAttribute("NotOnOrAfter") ?? "";
  const skew = MAX_SKEW_S * 1000;
  let condStatus: Status = "pass";
  let condDetail = `Window holds at ${opts.evaluateAt} with ±${MAX_SKEW_S}s skew.`;
  if (!cond || !nb || !noa) {
    condStatus = "warn";
    condDetail = "Conditions NotBefore / NotOnOrAfter missing: the SP falls back to its own replay window.";
  } else if (!ISO_UTC.test(nb) || !ISO_UTC.test(noa)) {
    condStatus = "block";
    condDetail = "Timestamps must be xs:dateTime in UTC with a trailing Z; offsets are rejected.";
  } else if (Date.parse(nb) - skew > now) {
    condStatus = "block";
    condDetail = `NotBefore is ${Math.round((Date.parse(nb) - now) / 1000)}s in the future, beyond ±${MAX_SKEW_S}s skew.`;
  } else if (Date.parse(noa) + skew <= now) {
    condStatus = "block";
    condDetail = `NotOnOrAfter passed ${Math.round((now - Date.parse(noa)) / 1000)}s ago, beyond ±${MAX_SKEW_S}s skew.`;
  }
  out.push({ key: "conditions", label: "Conditions window", status: condStatus, expected: `NotBefore ≤ now < NotOnOrAfter ±${MAX_SKEW_S}s`, observed: nb && noa ? `${nb} → ${noa}` : "(missing)", detail: condDetail });

  const authn = one(NS_ASSERTION, "AuthnStatement");
  const session = authn?.getAttribute("SessionNotOnOrAfter") ?? "";
  out.push({
    key: "session",
    label: "SessionNotOnOrAfter",
    status: !session ? "pass" : Date.parse(session) <= now ? "warn" : "pass",
    expected: "absent, or later than now",
    observed: session || "(not set)",
    detail: !session
      ? "No IdP session cap; the SP session policy applies."
      : Date.parse(session) <= now
        ? "IdP session already ended; the SP should force a fresh sign-in."
        : `IdP session valid for ${Math.round((Date.parse(session) - now) / 60000)} more minutes.`,
  });
  return out;
}
