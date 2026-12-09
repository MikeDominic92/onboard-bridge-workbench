// Minimal ASN.1 DER encoder/decoder, enough to build synthetic X.509 certificates for fixtures
// and to parse the validity window, subject, issuer, and signature algorithm out of any
// DER-encoded certificate embedded in a SAML <ds:X509Certificate> element.

import { mulberry32 } from "./crypto";

const TAG = {
  INTEGER: 0x02,
  BIT_STRING: 0x03,
  OCTET_STRING: 0x04,
  NULL: 0x05,
  OID: 0x06,
  UTF8: 0x0c,
  PRINTABLE: 0x13,
  UTC_TIME: 0x17,
  GENERALIZED_TIME: 0x18,
  SEQUENCE: 0x30,
  SET: 0x31,
  CONTEXT_0: 0xa0,
} as const;

const OID_NAMES: Record<string, string> = {
  "1.2.840.113549.1.1.1": "rsaEncryption",
  "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
  "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
  "2.5.4.3": "CN",
  "2.5.4.10": "O",
};

/* ---------------- Encoder ---------------- */

function encLength(len: number): number[] {
  if (len < 0x80) return [len];
  const bytes: number[] = [];
  let n = len;
  while (n > 0) {
    bytes.unshift(n & 0xff);
    n >>= 8;
  }
  return [0x80 | bytes.length, ...bytes];
}

function tlv(tag: number, content: number[]): number[] {
  return [tag, ...encLength(content.length), ...content];
}

const seq = (...items: number[][]) => tlv(TAG.SEQUENCE, items.flat());
const set = (...items: number[][]) => tlv(TAG.SET, items.flat());

function encOid(oid: string): number[] {
  const parts = oid.split(".").map(Number);
  const first = parts[0] ?? 0;
  const second = parts[1] ?? 0;
  const out = [first * 40 + second];
  for (const p of parts.slice(2)) {
    const stack: number[] = [p & 0x7f];
    let v = p >> 7;
    while (v > 0) {
      stack.unshift((v & 0x7f) | 0x80);
      v >>= 7;
    }
    out.push(...stack);
  }
  return tlv(TAG.OID, out);
}

function encInt(bytes: number[]): number[] {
  const b = [...bytes];
  if ((b[0] ?? 0) & 0x80) b.unshift(0);
  return tlv(TAG.INTEGER, b);
}

function encString(s: string): number[] {
  return tlv(TAG.UTF8, Array.from(new TextEncoder().encode(s)));
}

function encUtcTime(iso: string): number[] {
  const d = new Date(iso);
  const p = (n: number) => String(n).padStart(2, "0");
  const s = `${p(d.getUTCFullYear() % 100)}${p(d.getUTCMonth() + 1)}${p(d.getUTCDate())}${p(d.getUTCHours())}${p(
    d.getUTCMinutes(),
  )}${p(d.getUTCSeconds())}Z`;
  return tlv(TAG.UTC_TIME, Array.from(new TextEncoder().encode(s)));
}

function encName(cn: string, org: string): number[] {
  return seq(set(seq(encOid("2.5.4.10"), encString(org))), set(seq(encOid("2.5.4.3"), encString(cn))));
}

export interface SyntheticCertSpec {
  subjectCn: string;
  issuerCn: string;
  org: string;
  notBefore: string;
  notAfter: string;
  serialSeed: number;
  sha1?: boolean;
}

/** Build a structurally valid (synthetic, unsigned-by-any-real-CA) X.509 v3 certificate in DER. */
export function buildSyntheticCertificate(spec: SyntheticCertSpec): Uint8Array {
  const rand = mulberry32(spec.serialSeed);
  const randomBytes = (n: number) => Array.from({ length: n }, () => Math.floor(rand() * 256));
  const sigAlg = seq(encOid(spec.sha1 ? "1.2.840.113549.1.1.5" : "1.2.840.113549.1.1.11"), tlv(TAG.NULL, []));
  const modulus = randomBytes(96);
  modulus[0] = (modulus[0] ?? 0) | 0x80;
  const rsaPub = seq(encInt(modulus), encInt([0x01, 0x00, 0x01]));
  const spki = seq(seq(encOid("1.2.840.113549.1.1.1"), tlv(TAG.NULL, [])), tlv(TAG.BIT_STRING, [0, ...rsaPub]));
  const tbs = seq(
    tlv(TAG.CONTEXT_0, encInt([2])),
    encInt(randomBytes(12)),
    sigAlg,
    encName(spec.issuerCn, spec.org),
    seq(encUtcTime(spec.notBefore), encUtcTime(spec.notAfter)),
    encName(spec.subjectCn, spec.org),
    spki,
  );
  const signature = tlv(TAG.BIT_STRING, [0, ...randomBytes(96)]);
  return new Uint8Array(seq(tbs, sigAlg, signature));
}

/* ---------------- Decoder ---------------- */

interface Node {
  tag: number;
  start: number;
  headerLen: number;
  len: number;
  children: Node[];
}

function parseNode(bytes: Uint8Array, offset: number, end: number, depth = 0): Node {
  if (depth > 32) throw new Error("ASN.1 nesting too deep");
  const tag = bytes[offset];
  let lenByte = bytes[offset + 1];
  if (tag === undefined || lenByte === undefined) throw new Error("Truncated ASN.1 header");
  let len = 0;
  let headerLen = 2;
  if (lenByte & 0x80) {
    const count = lenByte & 0x7f;
    if (count === 0 || count > 4) throw new Error("Unsupported ASN.1 length");
    for (let i = 0; i < count; i++) {
      lenByte = bytes[offset + 2 + i];
      if (lenByte === undefined) throw new Error("Truncated ASN.1 length");
      len = (len << 8) | lenByte;
    }
    headerLen += count;
  } else {
    len = lenByte;
  }
  if (offset + headerLen + len > end) throw new Error("ASN.1 length exceeds buffer");
  const node: Node = { tag, start: offset, headerLen, len, children: [] };
  const constructed = (tag & 0x20) !== 0;
  if (constructed) {
    let p = offset + headerLen;
    const stop = p + len;
    while (p < stop) {
      const child = parseNode(bytes, p, stop, depth + 1);
      node.children.push(child);
      p = child.start + child.headerLen + child.len;
    }
  }
  return node;
}

function content(bytes: Uint8Array, n: Node): Uint8Array {
  return bytes.subarray(n.start + n.headerLen, n.start + n.headerLen + n.len);
}

function decOid(bytes: Uint8Array): string {
  const first = bytes[0] ?? 0;
  const parts = [Math.floor(first / 40), first % 40];
  let v = 0;
  for (let i = 1; i < bytes.length; i++) {
    const b = bytes[i] ?? 0;
    v = (v << 7) | (b & 0x7f);
    if (!(b & 0x80)) {
      parts.push(v);
      v = 0;
    }
  }
  return parts.join(".");
}

function decTime(tag: number, bytes: Uint8Array): string {
  const s = new TextDecoder().decode(bytes);
  let year: number;
  let rest: string;
  if (tag === TAG.UTC_TIME) {
    const yy = Number(s.slice(0, 2));
    year = yy >= 50 ? 1900 + yy : 2000 + yy;
    rest = s.slice(2);
  } else {
    year = Number(s.slice(0, 4));
    rest = s.slice(4);
  }
  const [mo, d, h, mi, se] = [0, 2, 4, 6, 8].map((i) => Number(rest.slice(i, i + 2) || "0"));
  return new Date(Date.UTC(year, (mo ?? 1) - 1, d, h, mi, se)).toISOString();
}

function decName(bytes: Uint8Array, n: Node): Record<string, string> {
  const out: Record<string, string> = {};
  for (const rdn of n.children) {
    for (const atv of rdn.children) {
      const [oidNode, valNode] = atv.children;
      if (!oidNode || !valNode) continue;
      const oid = decOid(content(bytes, oidNode));
      out[OID_NAMES[oid] ?? oid] = new TextDecoder().decode(content(bytes, valNode));
    }
  }
  return out;
}

export interface ParsedCertificate {
  serialHex: string;
  signatureAlgorithm: string;
  issuer: Record<string, string>;
  subject: Record<string, string>;
  notBefore: string;
  notAfter: string;
}

export function parseCertificate(der: Uint8Array): ParsedCertificate {
  const root = parseNode(der, 0, der.length);
  const tbs = root.children[0];
  if (root.tag !== TAG.SEQUENCE || !tbs) throw new Error("Not an X.509 certificate");
  let i = 0;
  if (tbs.children[0]?.tag === TAG.CONTEXT_0) i = 1; // explicit version
  const serial = tbs.children[i];
  const sigAlg = tbs.children[i + 1];
  const issuer = tbs.children[i + 2];
  const validity = tbs.children[i + 3];
  const subject = tbs.children[i + 4];
  if (!serial || !sigAlg || !issuer || !validity || !subject) throw new Error("Malformed TBSCertificate");
  const [nb, na] = validity.children;
  const algOid = sigAlg.children[0];
  if (!nb || !na || !algOid) throw new Error("Malformed validity");
  const oid = decOid(content(der, algOid));
  return {
    serialHex: Array.from(content(der, serial))
      .map((b) => b.toString(16).padStart(2, "0"))
      .join(":"),
    signatureAlgorithm: OID_NAMES[oid] ?? oid,
    issuer: decName(der, issuer),
    subject: decName(der, subject),
    notBefore: decTime(nb.tag, content(der, nb)),
    notAfter: decTime(na.tag, content(der, na)),
  };
}
