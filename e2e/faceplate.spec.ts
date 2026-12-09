import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { expect, test, type Page } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(HERE, "..");
const CLAIMS = JSON.parse(readFileSync(resolve(ROOT, "claims.json"), "utf8")) as { display: Record<string, string> };
const MODES = ["saml", "scim", "webhook", "hris", "comms", "arch"] as const;
const PROFILES = ["ethena-compliance-saas", "helpscout-solutions-mcp", "doppler-secrets-onboarding", "lms-hris-onboarding"] as const;
const FUZZ = ["", "a".repeat(10000), "🙂 مرحبا", "<script>x</script>", "-1", "1e309"];
const HONEST = "Runs locally in your browser · synthetic seed 20261207 · state persists in this browser profile until reset or evicted · full FastAPI + PostgreSQL 16 stack in repo.";

interface Guard {
  errors: string[];
  external: string[];
  bad: string[];
}

/** Fail on any console error, page error, cross-origin request, or HTTP >= 400 response. */
function guard(page: Page): Guard {
  const g: Guard = { errors: [], external: [], bad: [] };
  const origin = new URL(process.env.BASE_URL ?? "http://127.0.0.1:4173").origin;
  page.on("console", (m) => {
    if (m.type() === "error") g.errors.push(m.text());
  });
  page.on("pageerror", (e) => g.errors.push(`pageerror: ${e.message}`));
  page.on("request", (r) => {
    const u = r.url();
    if (!u.startsWith(origin) && !u.startsWith("data:") && !u.startsWith("blob:")) g.external.push(u);
  });
  page.on("response", (r) => {
    if (r.status() >= 400) g.bad.push(`${r.status()} ${r.url()}`);
  });
  return g;
}

function clean(g: Guard) {
  expect(g.errors, "console/page errors").toEqual([]);
  expect(g.external, "external requests").toEqual([]);
  expect(g.bad, "HTTP >= 400").toEqual([]);
}

async function boot(page: Page, query = "") {
  await page.goto(`/${query}`);
  await expect(page.getByTestId("saml-verdict")).toBeVisible();
  await expect(page.getByTestId("led-TEST")).toHaveAttribute("data-state", "live", { timeout: 20_000 });
}

async function mode(page: Page, m: (typeof MODES)[number]) {
  await page.getByTestId(`mode-tab-${m}`).click();
  await expect(page.getByTestId(`mode-tab-${m}`)).toHaveAttribute("aria-checked", "true");
}

/* ================================================================ viewport x theme matrix */

const VIEWPORTS = [
  { w: 360, h: 800 },
  { w: 390, h: 844 },
  { w: 1440, h: 900 },
];

for (const vp of VIEWPORTS) {
  for (const theme of ["light", "dark"] as const) {
    test(`craft ${vp.w}x${vp.h} ${theme}: axe, overflow, targets, fonts, matte wells, copy`, async ({ page }) => {
      const g = guard(page);
      await page.setViewportSize({ width: vp.w, height: vp.h });
      await boot(page, `?theme=${theme}`);
      await expect(page.locator("html")).toHaveAttribute("data-theme", theme);

      for (const m of MODES) {
        await mode(page, m);
        await page.waitForTimeout(120);
        const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
        expect(overflow, `horizontal overflow in ${m}`).toBeLessThanOrEqual(0);

        const axe = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"]).analyze();
        expect(axe.violations.map((v) => `${m}: ${v.id} ${v.nodes.map((n) => n.target.join(" ")).slice(0, 3).join(" | ")}`)).toEqual([]);

        const audit = await page.evaluate(() => {
          const retired = new RegExp(`(^|[\\s,"'])${["In", "ter"].join("")}([\\s,"']|$)`);
          const out = { retiredFont: [] as string[], blur: [] as string[], radius: [] as string[], shadow: [] as string[], small: [] as string[] };
          for (const el of Array.from(document.querySelectorAll<HTMLElement>("body *"))) {
            const cs = getComputedStyle(el);
            if (retired.test(cs.fontFamily)) out.retiredFont.push(el.tagName);
            if (cs.backdropFilter && cs.backdropFilter !== "none") out.blur.push(el.className.toString());
            const isLamp = el.classList.contains("lamp");
            if (!isLamp && parseFloat(cs.borderTopLeftRadius) > 0) out.radius.push(`${el.tagName}.${el.className}`);
            if (!isLamp && cs.boxShadow !== "none") out.shadow.push(`${el.tagName}.${el.className}`);
          }
          if (window.innerWidth <= 768) {
            const sel = "button, select, input:not([type=file]):not([type=checkbox]), textarea, [role=radio], summary, .check, a[href]";
            for (const el of Array.from(document.querySelectorAll<HTMLElement>(sel))) {
              const r = el.getBoundingClientRect();
              if (r.width === 0 || r.height === 0) continue;
              if (el.closest(".check") && el.tagName === "INPUT") continue;
              if (el.classList.contains("skip")) continue;
              if (r.height < 44 || r.width < 44) out.small.push(`${el.tagName}[${el.getAttribute("data-testid") ?? el.textContent?.trim().slice(0, 24)}] ${Math.round(r.width)}x${Math.round(r.height)}`);
            }
          }
          return out;
        });
        expect(audit.retiredFont, "retired sans computed font").toEqual([]);
        expect(audit.blur, "backdrop-filter on content").toEqual([]);
        expect(audit.radius, "non-zero radius outside LED lamps").toEqual([]);
        expect(audit.shadow, "box-shadow outside LED lamps").toEqual([]);
        expect(audit.small, "touch targets < 44px").toEqual([]);

        const text = await page.evaluate(() => document.body.innerText);
        expect(text, "punctuation dashes in UI copy").not.toMatch(/[—–]| - /);
      }
      expect(await page.title()).not.toMatch(/[—–]| - /);
      await expect(page.getByTestId("honest-mode")).toHaveText(HONEST);

      if (vp.w === 1440 || (vp.w === 390 && theme === "light")) {
        await mode(page, "saml");
        await page.evaluate(() => window.scrollTo(0, 0));
        await page.screenshot({ path: resolve(HERE, "screenshots", `${vp.w}x${vp.h}-${theme}.png`) });
      }
      clean(g);
    });
  }
}

/* ================================================================ golden path + lamps */

test("commit key runs the golden path and lamps reflect live state", async ({ page }) => {
  const g = guard(page);
  await page.setViewportSize({ width: 1440, height: 900 });
  await boot(page);
  await expect(page.getByTestId("primary-commit-key")).toHaveText("diagnose expired okta cert");
  await expect(page.getByTestId("primary-commit-key")).toHaveCSS("background-color", "rgb(184, 59, 20)");
  await page.getByTestId("primary-commit-key").click();
  await expect(page.getByTestId("mode-tab-saml")).toHaveAttribute("aria-checked", "true");
  await expect(page.getByTestId("saml-fault")).toHaveText("CERT_EXPIRED");
  await expect(page.getByTestId("led-IDP")).toHaveAttribute("data-state", "fault");
  await expect(page.locator("[data-testid^=queue-row-][data-selected=true]")).toHaveCount(1);
  await expect(page.getByTestId("lcd-tenant")).toContainText("larkspur-health.invalid");
  await expect(page.getByTestId("lcd-tenant")).toContainText("Okta / Workday");
  for (const id of ["IDP", "ACS", "CLK", "DIR", "HOOK", "TEST"]) {
    await expect(page.getByTestId(`led-${id}`)).toContainText(id);
  }
  // Queue click switches the bench to the row's instrument and diagnoses it immediately.
  await page.locator("[data-testid^=queue-select-AL-ETH-WEBHOOK]").first().click();
  await expect(page.getByTestId("mode-tab-webhook")).toHaveAttribute("aria-checked", "true");
  await expect(page.getByTestId("webhook-fault")).toHaveText("UPSTREAM_TIMEOUT_502");
  await page.getByTestId("filter-scim").click();
  await expect(page.locator("[data-testid^=queue-row-AL-ETH-SAML]")).toHaveCount(0);
  clean(g);
});

/* ================================================================ SAML + X.509 */

test("SAML: SAMLStorm, XSW, deflate, NameID format, live edit, X.509 fingerprint", async ({ page }) => {
  const g = guard(page);
  await page.setViewportSize({ width: 1440, height: 900 });
  await boot(page);
  await expect(page.getByTestId("saml-honesty")).toHaveText(
    "Structural & security-smell inspection · Full XML-DSig C14N cryptographic verification runs server-side",
  );

  await page.getByTestId("saml-sample-samlstorm").click();
  await expect(page.getByTestId("saml-security-alert")).toContainText("CVE-2025-29775");
  await expect(page.getByTestId("saml-security-alert")).toContainText("SAMLSTORM_COMMENT_INJECTION");
  await expect(page.getByTestId("saml-fault")).toHaveText("SAMLSTORM_COMMENT_INJECTION");

  await page.getByTestId("saml-sample-xsw").click();
  await expect(page.getByTestId("saml-security-alert")).toContainText("CVE-2025-25292");
  await expect(page.getByTestId("saml-fault")).toHaveText("XSW_SIGNATURE_WRAPPING");

  await page.getByTestId("saml-sample-redirect-deflate").click();
  await expect(page.getByTestId("saml-bytes")).toContainText("deflate+base64");
  await expect(page.getByTestId("saml-security-alert")).toHaveCount(0);

  await page.getByTestId("saml-sample-base64").click();
  await expect(page.getByTestId("saml-bytes")).toContainText("base64");

  await page.getByTestId("saml-sample-nameid-unspecified").click();
  await expect(page.getByTestId("saml-fault")).toHaveText("NAMEID_FORMAT_UNSPECIFIED");

  await page.getByTestId("saml-sample-clock-skew").click();
  await expect(page.getByTestId("saml-fault")).toHaveText("CLOCK_SKEW_EXCEEDED");
  await expect(page.getByTestId("led-CLK")).toHaveAttribute("data-state", "fault");

  await page.getByTestId("saml-sample-acs-drift").click();
  await expect(page.getByTestId("saml-fault")).toHaveText("ACS_URL_DRIFT");

  // Live paste: a hand-written comment inside NameID must trip the detector with no button press.
  await page.getByTestId("saml-sample-cert-expired").click();
  const xml = await page.getByTestId("saml-input").inputValue();
  const injected = xml.replace(/(<saml:NameID[^>]*>)([^<]+)(<\/saml:NameID>)/, "$1admin@acme-pilot.invalid<!---->.evil.invalid$3");
  await page.getByTestId("saml-input").fill(injected);
  await expect(page.getByTestId("saml-security-alert")).toContainText("CVE-2025-29775");
  await expect(page.locator("[role=alert]").filter({ hasText: "CVE-2025-29775" })).toHaveCount(1);

  // Live edit of NotOnOrAfter on a healthy assertion flips the Conditions window.
  await page.getByTestId("saml-preset-saml-eth-valid").click();
  await expect(page.getByTestId("saml-fault")).toHaveText("SAML_OK");
  const ok = await page.getByTestId("saml-input").inputValue();
  await page.getByTestId("saml-input").fill(ok.replace(/(<saml:Conditions NotBefore="[^"]+" NotOnOrAfter=")[^"]+"/, '$12026-12-07T14:00:00Z"'));
  await expect(page.getByTestId("saml-check-conditions")).toContainText("fault");
  await expect(page.getByTestId("saml-verdict-chip")).toHaveText("fault");

  // X.509: embedded cert from the payload, then standalone PEM paste with GeneralizedTime.
  await expect(page.getByTestId("cert-fingerprint")).toHaveText(/^([0-9A-F]{2}:){31}[0-9A-F]{2}$/);
  await expect(page.getByTestId("cert-timeline")).toBeVisible();
  await page.getByTestId("cert-sample-generalized").click();
  await expect(page.getByTestId("cert-readout")).toContainText("GeneralizedTime");
  await expect(page.getByTestId("cert-expiry-chip")).toContainText("days remaining");
  await page.getByTestId("cert-sample-expiring").click();
  await expect(page.getByTestId("cert-expiry-chip")).toContainText("expires in 12 day(s)");

  // XML is rendered as text nodes only: a script payload never becomes an element.
  await page.getByTestId("saml-input").fill('<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"><script>window.__x=1</script></samlp:Response>');
  await expect(page.getByTestId("saml-error")).toBeVisible();
  expect(await page.evaluate(() => (window as unknown as { __x?: number }).__x)).toBeUndefined();
  clean(g);
});

/* ================================================================ webhooks */

test("webhooks: GitHub golden vector, Stripe t.rawBody, Help Scout SHA1, Beacon, vault, repro", async ({ page }) => {
  const g = guard(page);
  await page.setViewportSize({ width: 1440, height: 900 });
  await boot(page);
  await mode(page, "webhook");

  await page.getByTestId("provider-github").click();
  await page.getByTestId("kat-github").click();
  await expect(page.getByTestId("webhook-secret")).toHaveValue("It's a Secret to Everybody");
  await expect(page.getByTestId("webhook-body")).toHaveValue("Hello, World!");
  await expect(page.getByTestId("webhook-header")).toHaveValue("sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17");
  await expect(page.getByTestId("webhook-verify-result")).toHaveText("verified true");
  await expect(page.getByTestId("webhook-bytes")).toContainText("13 B utf-8");
  // One trailing newline breaks it, and the byte counter shows why.
  await page.getByTestId("webhook-body").fill("Hello, World!\n");
  await expect(page.getByTestId("webhook-verify-result")).toHaveText("verified false");
  await expect(page.getByTestId("webhook-bytes")).toContainText("14 B utf-8");

  await page.getByTestId("provider-stripe").click();
  await page.getByTestId("kat-stripe").click();
  await expect(page.getByTestId("webhook-verify-result")).toHaveText("verified true");
  await expect(page.getByTestId("webhook-replay-window")).toContainText("age 42s · inside 300s window");
  await page.getByTestId("webhook-clock").fill("1796656200");
  await expect(page.getByTestId("webhook-verify-result")).toHaveText("verified false");
  await expect(page.getByTestId("webhook-replay-window")).toContainText("outside");

  await page.getByTestId("provider-helpscout").click();
  await page.getByTestId("kat-helpscout").click();
  await expect(page.getByTestId("webhook-verify-result")).toHaveText("verified true");
  await expect(page.getByTestId("beacon-result")).toHaveText("beacon verified true");
  await page.getByTestId("beacon-email").fill("someone.else@cedarpine-outfitters.invalid");
  await expect(page.getByTestId("beacon-result")).toHaveText("beacon verified false");

  // Non-extractable CryptoKey in IndexedDB, then verify with the vault key instead of the text secret.
  await page.getByTestId("webhook-vault-save").click();
  await expect(page.getByTestId("webhook-vault-state")).toContainText("extractable=false");
  await page.getByTestId("webhook-use-vault").check();
  await expect(page.getByTestId("webhook-verify-result")).toHaveText("verified true");
  const stored = await page.evaluate(
    () =>
      new Promise<{ extractable: boolean; type: string; inLocalStorage: boolean }>((res) => {
        const req = indexedDB.open("onboardbridge-vault");
        req.onsuccess = () => {
          const tx = req.result.transaction("keys", "readonly");
          const all = tx.objectStore("keys").getAll();
          all.onsuccess = () => {
            const k = (all.result[0] as { key: CryptoKey }).key;
            req.result.close();
            res({ extractable: k.extractable, type: k.type, inLocalStorage: (localStorage.getItem("onboardbridge:v1:state") ?? "").includes("hs_demo_secret_cedarpine_vault") });
          };
        };
      }),
  );
  expect(stored.extractable).toBe(false);
  expect(stored.type).toBe("secret");

  // Canonical provider: preset delivery classification and the 20-line stdlib repro download.
  await page.getByTestId("webhook-preset-wh-eth-502").click();
  await expect(page.getByTestId("webhook-fault")).toHaveText("UPSTREAM_TIMEOUT_502");
  const [dl] = await Promise.all([page.waitForEvent("download"), page.getByTestId("webhook-repro-download").click()]);
  expect(dl.suggestedFilename()).toBe("repro.py");
  const script = readFileSync((await dl.path()) as string, "utf8");
  expect(script.trimEnd().split("\n")).toHaveLength(20);
  expect(script).toContain("import hashlib, hmac, os, time, urllib.error, urllib.request");
  clean(g);
});

/* ================================================================ SCIM + HRIS + ROI */

test("SCIM classifies all 10 RFC 7644 scimTypes; HRIS CSV and ROI recompute live", async ({ page }) => {
  const g = guard(page);
  await page.setViewportSize({ width: 1440, height: 900 });
  await boot(page);
  await mode(page, "scim");
  await expect(page.getByTestId("scim-fault")).toHaveText("DUPLICATE_EXTERNAL_ID_409");
  for (const t of ["invalidFilter", "tooMany", "uniqueness", "mutability", "invalidSyntax", "invalidPath", "noTarget", "invalidValue", "invalidVers", "sensitive"]) {
    await page.getByTestId(`scim-type-${t}`).click();
    await expect(page.getByTestId("scim-finding-type").first()).toContainText(t);
  }
  await page.getByTestId("scim-snippet-doppler-username").click();
  await expect(page.getByTestId("scim-findings")).toContainText("userName differs from emails[0].value");
  await page.getByTestId("scim-input").fill('{"schemas": [');
  await expect(page.getByTestId("scim-error")).toBeVisible();

  await mode(page, "hris");
  const count = async (k: string) => Number(await page.getByTestId(`hris-count-${k}`).innerText());
  const total = await count("total_rows");
  const skipped = await count("skipped_missing_manager");
  expect(await count("duplicate_emails")).toBeGreaterThan(0);
  expect(await count("deprovisioned")).toBeGreaterThan(0);
  const csv = await page.getByTestId("hris-input").inputValue();
  await page.getByTestId("hris-input").fill(`${csv}ZZ-900,new.hire@larkspur-health.invalid,New Hire,Compliance,,active\n`);
  await expect(page.getByTestId("hris-count-total_rows")).toHaveText(String(total + 1));
  await expect(page.getByTestId("hris-count-skipped_missing_manager")).toHaveText(String(skipped + 1));
  const [dl] = await Promise.all([page.waitForEvent("download"), page.getByTestId("hris-download").click()]);
  const report = JSON.parse(readFileSync((await dl.path()) as string, "utf8")) as { counts: { total_rows: number } };
  expect(report.counts.total_rows).toBe(total + 1);
  await page.getByTestId("hris-attach").click();
  await expect(page.getByTestId("mode-tab-comms")).toHaveAttribute("aria-checked", "true");
  await expect(page.getByTestId("comms-evidence")).toContainText("EV-HRIS-");

  const before = await page.getByTestId("roi-monthly").innerText();
  await page.getByTestId("roi-tickets").fill("5000");
  await expect(page.getByTestId("roi-monthly")).not.toHaveText(before);
  await expect(page.getByTestId("roi-monthly")).toHaveText("$12,600.00");
  clean(g);
});

/* ================================================================ mutation fuzz */

test("mutation fuzz: every primary input survives hostile strings with zero errors", async ({ page }) => {
  const g = guard(page);
  await page.setViewportSize({ width: 1440, height: 900 });
  await boot(page);
  const targets: Array<[(typeof MODES)[number], string]> = [
    ["saml", "saml-input"],
    ["saml", "cert-input"],
    ["scim", "scim-input"],
    ["webhook", "webhook-body"],
    ["webhook", "webhook-header"],
    ["webhook", "webhook-clock"],
    ["hris", "hris-input"],
    ["comms", "roi-tickets"],
    ["comms", "roi-deflection"],
    ["comms", "comms-notes"],
  ];
  for (const [m, id] of targets) {
    await mode(page, m);
    for (const s of FUZZ) {
      await page.getByTestId(id).fill(s);
      await page.waitForTimeout(30);
    }
  }
  await mode(page, "comms");
  await expect(page.getByTestId("roi-clamped")).toBeVisible();
  await mode(page, "saml");
  await expect(page.getByTestId("led-row")).toBeVisible();
  expect(await page.evaluate(() => document.querySelectorAll("script:not([type=module])").length)).toBe(0);
  clean(g);
});

/* ================================================================ persistence + reset + export/import */

test("persistence: approve, reload, export, reset to seed, import roundtrip", async ({ page }) => {
  const g = guard(page);
  await page.setViewportSize({ width: 1440, height: 900 });
  await boot(page);
  await mode(page, "comms");
  await expect(page.getByTestId("ledger-status")).toContainText("valid · 7/7 links");
  const seedHead = (await page.getByTestId("ledger-status").innerText()).split("head ")[1];

  await page.getByTestId("comms-generate").click();
  await page.getByTestId("comms-approver").fill("Onboarding Lead (synthetic)");
  await page.getByTestId("comms-approve").click();
  await expect(page.getByTestId("comms-receipt")).toContainText("receipt #7 · DRAFT_APPROVED");
  await expect(page.getByTestId("ledger-status")).toContainText("valid · 8/8 links");

  const firstRow = page.locator("[data-testid^=resolve-]").first();
  const rowId = ((await firstRow.getAttribute("data-testid")) ?? "").replace("resolve-", "");
  await firstRow.click();
  await mode(page, "saml");
  await page.getByTestId("saml-sample-xsw").click();
  await page.getByTestId("bench-divider").focus();
  await page.keyboard.press("ArrowRight");
  await page.keyboard.press("ArrowRight");
  await expect(page.getByTestId("bench-divider")).toHaveAttribute("aria-valuenow", "36");

  await page.reload();
  await expect(page.getByTestId("saml-verdict")).toBeVisible();
  await expect(page.getByTestId("saml-fault")).toHaveText("XSW_SIGNATURE_WRAPPING");
  await expect(page.getByTestId(`resolve-${rowId}`)).toHaveAttribute("aria-pressed", "true");
  await expect(page.getByTestId("bench-divider")).toHaveAttribute("aria-valuenow", "36");
  await mode(page, "comms");
  await expect(page.getByTestId("ledger-status")).toContainText("valid · 8/8 links");
  await expect(page.getByTestId("comms-issued")).toContainText("approved");
  await expect(page.getByTestId("comms-decision")).toHaveText("approved");
  await expect(page.getByTestId("comms-approver")).toHaveValue("Onboarding Lead (synthetic)");

  await page.getByTestId("lab-controls").click();
  const [dl] = await Promise.all([page.waitForEvent("download"), page.getByTestId("lab-export").click()]);
  const exported = readFileSync((await dl.path()) as string, "utf8");
  const bundle = JSON.parse(exported) as { format: string; seed: number; receipts: unknown[]; state: { resolved: string[] } };
  expect(bundle.format).toBe("onboardbridge.state.v1");
  expect(bundle.seed).toBe(20261207);
  expect(bundle.receipts).toHaveLength(8);
  expect(bundle.state.resolved).toContain(rowId);
  expect(exported).not.toContain("hs_demo_secret");

  await page.getByTestId("lab-controls").click();
  await page.getByTestId("lab-reset").click();
  await expect(page.getByTestId("ledger-status")).toContainText("valid · 7/7 links");
  await expect(page.getByTestId("ledger-status")).toContainText(`head ${seedHead}`);
  await expect(page.getByTestId(`resolve-${rowId}`)).toHaveAttribute("aria-pressed", "false");
  await expect(page.getByTestId("bench")).toHaveAttribute("data-seed", "20261207");
  expect(await page.evaluate(() => JSON.parse(localStorage.getItem("onboardbridge:v1:state") ?? "{}").seed)).toBe(20261207);
  await page.reload();
  await mode(page, "comms");
  await expect(page.getByTestId("ledger-status")).toContainText("valid · 7/7 links");

  await page.getByTestId("lab-controls").click();
  await page.getByTestId("lab-import-file").setInputFiles({ name: "state.json", mimeType: "application/json", buffer: Buffer.from(exported) });
  await expect(page.getByTestId("ledger-status")).toContainText("valid · 8/8 links");
  await expect(page.getByTestId(`resolve-${rowId}`)).toHaveAttribute("aria-pressed", "true");
  clean(g);
});

/* ================================================================ presets, trace, claims */

test("all four ?profile= presets switch in under one second", async ({ page }) => {
  const g = guard(page);
  await page.setViewportSize({ width: 1440, height: 900 });
  await boot(page);
  const domains: Record<string, string> = {
    "ethena-compliance-saas": "larkspur-health.invalid",
    "helpscout-solutions-mcp": "brightwater-outfitters.invalid",
    "doppler-secrets-onboarding": "cobaltridge.invalid",
    "lms-hris-onboarding": "maplegrove-learning.invalid",
  };
  for (const id of [...PROFILES].reverse()) {
    const t0 = Date.now();
    await page.getByTestId("profile-switcher").selectOption(id);
    await expect(page.getByTestId("lcd-tenant")).toContainText(domains[id] as string);
    await expect(page.locator("[data-testid^=queue-row-]").first()).toBeVisible();
    expect(Date.now() - t0).toBeLessThan(1000);
    expect(new URL(page.url()).searchParams.get("profile")).toBe(id);
  }
  for (const id of PROFILES) {
    await page.goto(`/?profile=${id}`);
    await expect(page.getByTestId("lcd-tenant")).toContainText(domains[id] as string);
    await page.getByTestId("primary-commit-key").click();
    await expect(page.locator("[data-testid^=queue-row-][data-selected=true]")).toHaveCount(1);
  }
  clean(g);
});

test("trace drawer opens with ~ and logs WebCrypto, parses, and storage writes", async ({ page }) => {
  const g = guard(page);
  await page.setViewportSize({ width: 1440, height: 900 });
  await boot(page);
  await page.locator("body").click({ position: { x: 5, y: 880 } });
  await page.keyboard.press("Shift+Backquote");
  await expect(page.getByTestId("trace-drawer")).toBeVisible();
  await mode(page, "webhook");
  await page.getByTestId("kat-github-shortcut").click();
  await expect(page.getByTestId("trace-log")).toContainText("crypto.subtle.verify");
  await expect(page.getByTestId("trace-log")).toContainText("DOMParser");
  await expect(page.getByTestId("trace-log")).toContainText("idb receipts.put");
  await expect(page.getByTestId("trace-log")).toContainText(/in:[0-9a-f]{16}/);
  await page.getByTestId("trace-drawer-toggle").click();
  await expect(page.getByTestId("trace-drawer")).toHaveCount(0);
  clean(g);
});

test("claims parity: every data-claim matches claims.json; arch diagrams captured", async ({ page }) => {
  const g = guard(page);
  await page.setViewportSize({ width: 1440, height: 900 });
  await boot(page);
  await mode(page, "arch");
  const claims = await page.locator("[data-claim]").evaluateAll((els) => els.map((e) => [e.getAttribute("data-claim"), e.textContent?.trim()]));
  expect(claims.length).toBeGreaterThan(5);
  for (const [key, value] of claims) {
    if (!key || key.startsWith("proof_")) continue;
    expect(value, key).toBe(CLAIMS.display[key]);
  }
  for (const theme of ["light", "dark"] as const) {
    await page.goto(`/?theme=${theme}#arch`);
    await expect(page.getByTestId("architecture-view")).toBeVisible();
    await page.waitForTimeout(250);
    await page.screenshot({ path: resolve(ROOT, "docs", `arch-${theme}.png`) });
  }
  clean(g);
});
