# Security Policy

## Scope

OnboardBridge is a clean-room portfolio instrument. It ships no customer data, no production credentials, and no connection to any real identity provider, HRIS, or webhook sender. Every tenant, person, mailbox, and host is synthetic and lives on an RFC 2606 reserved domain (`.invalid`, `.example`, `example.com`).

## Zero-secret guarantee

* Demo signing secrets are labeled placeholders (`demo-signing-key-*`, `whsec_demo_*`, `hs_demo_*`) that sign synthetic bodies only.
* `scripts/check_confidentiality.py --git-log` fails CI on real email addresses, provider key shapes, private keys, banned host patterns, and attribution footers, in files and in commit messages.
* HMAC keys saved in the browser are imported with `crypto.subtle.importKey(..., extractable: false)` and stored as `CryptoKey` objects in IndexedDB. They are never written to `localStorage` and never appear in an Export State bundle.
* The static build (`VITE_APP_MODE=browser`) makes zero network requests. `netlify.toml` enforces `connect-src 'self'`, so any accidental egress fails loudly.

## XML posture

| Threat | Browser instrument | Server (`backend/app/services/saml_inspector.py`) |
| :-- | :-- | :-- |
| XXE and entity expansion | `DOMParser` never fetches external entities; any `<!DOCTYPE>` is flagged `DOCTYPE_DECLARED` | DTD and ENTITY declarations rejected before parsing |
| SAMLStorm (CVE-2025-29775, CERT/CC VU#475445) | `TreeWalker(NodeFilter.SHOW_COMMENT)` over `ds:SignedInfo`, `ds:DigestValue`, and `saml:NameID`; any comment raises a blocking `role="alert"` | Structural checks; production SPs must verify after exclusive C14N |
| XML Signature Wrapping (CVE-2025-25292) | Flags more than one `Assertion`, more than one `ds:Reference` in `SignedInfo`, or a `Reference@URI` that does not match the signed parent `ID` | Reference URI must equal the Assertion ID |
| Script injection via pasted XML | XML is rendered through React text nodes only, never `innerHTML` | Responses are JSON |

The browser inspector is a structural and security-smell inspector. Full XML-DSig verification with exclusive C14N and the IdP certificate belongs on the server, and the UI says so in plain text.

## Reporting a vulnerability

Open a private report through **GitHub Security Advisories** on this repository (Security tab, "Report a vulnerability"). Please include the payload or steps that reproduce the issue on synthetic data. Do not include real customer data. Expect an acknowledgement within five business days.
