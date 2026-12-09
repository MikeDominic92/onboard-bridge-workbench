# Engineering Decisions

## Rejected alternatives

**1. A JavaScript XML-DSig library in the browser.** Shipping `xml-crypto` or a WebAssembly libxml2 build would let the page claim full signature verification. It was rejected: exclusive C14N in the browser roughly triples the bundle, the most used JavaScript signature library itself shipped the SAMLStorm comment bug this tool now detects (CVE-2025-29775 in xml-crypto), and a portfolio page that claims cryptographic verification it cannot fully guarantee is worse than one that states its boundary. The browser does structural and security-smell inspection with native `DOMParser` and `TreeWalker`; full C14N verification stays on the server, and the SAML well says exactly that.

**2. String equality for HMAC checks.** Computing the expected MAC and comparing hex strings with `===` (or a hand-written constant-time loop) is the common shortcut. Every verification path now hands the received MAC bytes to `crypto.subtle.verify`, which compares inside the browser's crypto implementation. That also made the vault possible: a key saved with `extractable: false` can verify but can never be read back, so there is no hex string to compare.

**3. `DecompressionStream("deflate-raw")` for HTTP-Redirect payloads.** It is native, but asynchronous, and absent in older engines. `fflate@0.8.4` `inflateSync` is a few kilobytes, synchronous, and lets the inspector decode on every keystroke without a promise race between stale and fresh input.

**4. `localStorage` for everything.** Simpler, but a hash chain of receipts must survive a crash mid-write, and keys must stay non-extractable objects. State is split: `localStorage` (`onboardbridge:v1:state`) holds small validated preferences and edits; IndexedDB (`onboardbridge-vault`) holds receipts and drafts in `durability: "strict"` transactions plus `CryptoKey` objects.

## Failure modes solved

**SAMLStorm comment truncation (CVE-2025-29775).** `admin@acme-pilot.invalid<!---->.attacker.invalid` reads as the admin address to any parser that takes the first text node, while the digest covers the whole canonical form. `textContent` hides the problem because it concatenates both halves. The detector walks comment nodes inside `SignedInfo`, `DigestValue`, and `NameID` and reports the innermost node only, so one injected comment produces one alert, not two.

**One trailing newline breaks a webhook signature.** Pasting a body from a terminal often adds `\n`. A verifier that parses and re-serializes JSON silently erases that difference. Raw provider modes now sign the exact textarea string, the well shows the UTF-8 byte count and body SHA-256 live, and a mismatch on a body ending in a newline says so explicitly.

**Reset Demo hanging on a second tab.** `indexedDB.deleteDatabase` stays blocked while any tab holds an open connection. The vault opens with a `blocking` handler that closes its own handle, Reset closes the local handle before deleting, and a `BroadcastChannel("onboardbridge-sync")` message makes other tabs reload onto the fresh seed.

**Static hosting logged 404s on every boot.** The API client probed `/api/health` to choose live or standalone mode, which produced a failed request on any static host. With `VITE_APP_MODE=browser` the client returns standalone without a single fetch, and Playwright fails the run on any cross-origin request or HTTP status of 400 or more.

**UTCTime century ambiguity.** X.509 encodes years before 2050 as two-digit `UTCTime` and later years as four-digit `GeneralizedTime` (RFC 5280). The parser maps `YY >= 50` to `19YY`, the synthetic encoder switches tags at 2050, and the certificate readout shows which encoding each bound used.
