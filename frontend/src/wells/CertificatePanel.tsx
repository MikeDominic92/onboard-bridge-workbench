import { useEffect, useState } from "react";
import { useWorkbench } from "../state";
import {
  certificateFingerprint,
  decodeCertificateInput,
  expiryReadout,
  parseCertificate,
  syntheticPem,
  type ExpiryReadout,
  type ParsedCertificate,
} from "../lib/asn1";
import { DEMO_NOW } from "../lib/saml";
import { trace } from "../lib/trace";
import { Chip, KV, Section } from "../components/bits";
import { useRunGuard } from "./common";

const SAMPLE_CERTS: Array<{ id: string; label: string; pem: () => string }> = [
  {
    id: "valid",
    label: "valid pem",
    pem: () => syntheticPem({ subjectCn: "idp.acme-pilot.invalid", issuerCn: "Acme Pilot Synthetic Signing CA", org: "Acme Pilot", notBefore: "2025-12-01T00:00:00Z", notAfter: "2027-12-01T00:00:00Z", serialSeed: 41 }),
  },
  {
    id: "expiring",
    label: "expires in 12d",
    pem: () => syntheticPem({ subjectCn: "idp.acme-pilot.invalid", issuerCn: "Acme Pilot Synthetic Signing CA", org: "Acme Pilot", notBefore: "2024-12-19T00:00:00Z", notAfter: "2026-12-19T23:59:59Z", serialSeed: 42 }),
  },
  {
    id: "generalized",
    label: "generalizedtime 2050+",
    pem: () => syntheticPem({ subjectCn: "idp.acme-pilot.invalid", issuerCn: "Acme Pilot Synthetic Root", org: "Acme Pilot", notBefore: "2026-12-08T00:00:00Z", notAfter: "2051-01-01T00:00:00Z", serialSeed: 43 }),
  },
];

interface CertView {
  cert: ParsedCertificate;
  fingerprint: string;
  expiry: ExpiryReadout;
  bytes: number;
  source: string;
}

export function CertificatePanel({ embedded, issueInstant }: { embedded: string | null; issueInstant: string | null }) {
  const { inputs, setInput } = useWorkbench();
  const [text, setText] = useState(inputs.cert ?? "");
  const [view, setView] = useState<CertView | null>(null);
  const [error, setError] = useState<string | null>(null);
  const guard = useRunGuard();
  const source = text.trim() ? text : (embedded ?? "");
  const sourceLabel = text.trim() ? "pasted certificate" : embedded ? "ds:X509Certificate from the payload" : "none";

  useEffect(() => {
    const isCurrent = guard();
    if (!source.trim()) {
      setView(null);
      setError(null);
      return;
    }
    (async () => {
      try {
        const der = decodeCertificateInput(source);
        const cert = parseCertificate(der);
        const fingerprint = await certificateFingerprint(der);
        if (!isCurrent()) return;
        setView({ cert, fingerprint, expiry: expiryReadout(cert, DEMO_NOW), bytes: der.length, source: sourceLabel });
        setError(null);
        trace("x509", `ASN.1 DER ${der.length}B ${cert.timeEncoding.notAfter} notAfter=${cert.notAfter.slice(0, 10)} sha256=${fingerprint.slice(0, 17)}`, der);
      } catch (e) {
        if (!isCurrent()) return;
        setView(null);
        setError(e instanceof Error ? e.message : String(e));
        trace("x509", `DER decode rejected: ${e instanceof Error ? e.message : "error"}`, source);
      }
    })();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [source]);

  const onInput = (v: string) => {
    setText(v);
    setInput("cert", v);
  };

  const anomaly = view && issueInstant && Date.parse(view.cert.notBefore) > Date.parse(issueInstant);

  return (
    <Section label="x.509 signing certificate · asn.1 der" id="cert-label" aside={<span className="label">source: {view?.source ?? sourceLabel}</span>}>
      <div className="split split--2">
        <div className="section">
          <textarea
            className="field"
            aria-label="Certificate PEM or Base64 DER"
            data-testid="cert-input"
            rows={6}
            placeholder="paste -----BEGIN CERTIFICATE----- or base64 der; leave empty to read the payload's embedded certificate"
            spellCheck={false}
            autoComplete="off"
            value={text}
            onInput={(e) => onInput(e.currentTarget.value)}
            onChange={() => undefined}
          />
          <div className="row">
            {SAMPLE_CERTS.map((c) => (
              <button key={c.id} type="button" className="key key--quiet key--case" onClick={() => onInput(c.pem())} data-testid={`cert-sample-${c.id}`}>
                {c.label}
              </button>
            ))}
            <button type="button" className="key key--quiet" onClick={() => onInput("")} disabled={!text}>
              use embedded
            </button>
          </div>
        </div>
        <div className="section" aria-live="polite">
          {error ? (
            <div className="alert" role="alert" data-testid="cert-error">
              {error}
            </div>
          ) : null}
          {view ? (
            <>
              <div className="row">
                <Chip status={view.expiry.tone === "fault" ? "block" : view.expiry.tone} testId="cert-expiry-chip">
                  {view.expiry.label}
                </Chip>
                {anomaly ? <Chip status="block">notBefore after IssueInstant</Chip> : <Chip status="pass">notBefore before IssueInstant</Chip>}
              </div>
              <div
                className="timeline"
                data-testid="cert-timeline"
                role="img"
                aria-label={`Validity timeline: ${view.expiry.label}`}
              >
                <span className="timeline__fill" data-tone={view.expiry.tone} style={{ width: `${Math.round(view.expiry.progress * 100)}%` }} />
                <span className="timeline__now" style={{ left: `calc(${(view.expiry.progress * 100).toFixed(2)}% - 1px)` }} />
              </div>
              <div className="row mono muted" style={{ justifyContent: "space-between" }}>
                <span>{view.cert.notBefore.slice(0, 10)}</span>
                <span>now {DEMO_NOW.slice(0, 10)}</span>
                <span>{view.cert.notAfter.slice(0, 10)}</span>
              </div>
              <div className="recess">
                <KV
                  testId="cert-readout"
                  rows={[
                    ["subject", Object.entries(view.cert.subject).map(([k, v]) => `${k}=${v}`).join(", ")],
                    ["issuer", Object.entries(view.cert.issuer).map(([k, v]) => `${k}=${v}`).join(", ")],
                    ["serial", view.cert.serialHex],
                    ["signature", view.cert.signatureAlgorithm],
                    ["not before", `${view.cert.notBefore.replace(".000Z", "Z")} (${view.cert.timeEncoding.notBefore})`],
                    ["not after", `${view.cert.notAfter.replace(".000Z", "Z")} (${view.cert.timeEncoding.notAfter})`],
                    ["der bytes", String(view.bytes)],
                    ["sha-256", <span data-testid="cert-fingerprint" key="fp">{view.fingerprint}</span>],
                  ]}
                />
              </div>
            </>
          ) : !error ? (
            <p className="body muted">No certificate in the payload and none pasted.</p>
          ) : null}
        </div>
      </div>
    </Section>
  );
}
