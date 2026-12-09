import { expect, test, type Page } from "@playwright/test";
import { copyFileSync, mkdirSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const SHOTS = join(HERE, "screenshots");
mkdirSync(SHOTS, { recursive: true });

const VIEWPORTS = [
  { name: "320x728", width: 320, height: 728 },
  { name: "390x844", width: 390, height: 844 },
  { name: "768x1024", width: 768, height: 1024 },
  { name: "1440x900", width: 1440, height: 900 },
] as const;

const THEMES = ["light", "dark"] as const;

const PROFILES = [
  "ethena-compliance-saas",
  "helpscout-solutions-mcp",
  "doppler-secrets-onboarding",
  "lms-hris-onboarding",
] as const;

const VIEWS = ["queue", "inspector", "webhooks", "comms", "architecture"] as const;

function trackConsoleErrors(page: Page): string[] {
  const errors: string[] = [];
  page.on("console", (msg) => {
    if (msg.type() !== "error") return;
    const text = msg.text();
    // The only expected error: on a static preview without a backend, the one-time /api/health
    // probe answers 404 or 405 before the in-browser engine takes over. Anything else fails.
    let path = "";
    try {
      path = new URL(msg.location().url).pathname;
    } catch {
      path = "";
    }
    if (path === "/api/health" && /Failed to load resource: the server responded with a status of 40[45]\b/.test(text)) return;
    errors.push(`${text}${path ? ` (${path})` : ""}`);
  });
  page.on("pageerror", (err) => errors.push(`pageerror: ${err.message}`));
  return errors;
}

async function open(page: Page, query: string) {
  await page.goto(`/?${query}`);
  await expect(page.getByTestId("topbar")).toBeVisible();
  await expect(page.getByTestId("tenant-name").first()).not.toBeEmpty();
  await expect(page.getByTestId("api-mode")).toBeVisible();
}

async function assertNoHorizontalOverflow(page: Page, label: string) {
  const m = await page.evaluate(() => ({
    scroll: document.documentElement.scrollWidth,
    inner: window.innerWidth,
  }));
  expect(m.scroll, `${label}: documentElement.scrollWidth ${m.scroll} > innerWidth ${m.inner}`).toBeLessThanOrEqual(m.inner);
}

async function assertHeaderNotClipped(page: Page, label: string) {
  const clipped = await page.evaluate(() => {
    const bar = document.querySelector('[data-testid="topbar"]');
    if (!bar) return ["topbar missing"];
    const vw = window.innerWidth;
    const out: string[] = [];
    bar.querySelectorAll<HTMLElement>("button, select, a, input, [role=button]").forEach((el) => {
      const r = el.getBoundingClientRect();
      if (r.width === 0 || r.height === 0) return;
      if (r.right > vw + 0.5 || r.left < -0.5) out.push(`${el.tagName.toLowerCase()}#${el.id || el.textContent?.trim().slice(0, 24)} right=${r.right.toFixed(1)}`);
    });
    return out;
  });
  expect(clipped, `${label}: top-bar controls clipped at right edge`).toEqual([]);
}

async function assertTabsDoNotOverlap(page: Page, label: string) {
  const overlaps = await page.evaluate(() => {
    // Tabs may wrap onto two rows on phones, so compare true rectangle intersection.
    const tabs = [...document.querySelectorAll<HTMLElement>('[role="tab"]')].map((t) => ({ id: t.dataset.testid, r: t.getBoundingClientRect() }));
    const out: string[] = [];
    for (let i = 0; i < tabs.length; i++) {
      for (let j = i + 1; j < tabs.length; j++) {
        const a = tabs[i]!.r;
        const b = tabs[j]!.r;
        const x = Math.min(a.right, b.right) - Math.max(a.left, b.left);
        const y = Math.min(a.bottom, b.bottom) - Math.max(a.top, b.top);
        if (x > 0.5 && y > 0.5) out.push(`${tabs[i]!.id} overlaps ${tabs[j]!.id} by ${x.toFixed(1)}x${y.toFixed(1)}px`);
      }
    }
    return out;
  });
  expect(overlaps, `${label}: workspace tabs overlap`).toEqual([]);
}

/** Every workspace tab must be fully on screen and unclipped by its tablist (no hidden scroller). */
async function assertTabsVisible(page: Page, label: string) {
  const problems = await page.evaluate(() => {
    const vw = window.innerWidth;
    const out: string[] = [];
    const lists = [...document.querySelectorAll<HTMLElement>('[role="tablist"]')];
    if (!lists.length) return ["no [role=tablist]"];
    for (const list of lists) {
      const lr = list.getBoundingClientRect();
      if (lr.width === 0 || lr.height === 0) continue;
      const tabs = [...list.querySelectorAll<HTMLElement>('[role="tab"]')];
      for (const tab of tabs) {
        const cs = getComputedStyle(tab);
        if (cs.display === "none" || cs.visibility === "hidden") continue;
        const r = tab.getBoundingClientRect();
        const name = tab.dataset.testid ?? tab.textContent?.trim();
        if (r.width === 0 || r.height === 0) {
          out.push(`${name} has zero size`);
          continue;
        }
        if (r.right > vw + 0.5) out.push(`${name} right=${r.right.toFixed(1)} > innerWidth ${vw}`);
        if (r.left < -0.5) out.push(`${name} left=${r.left.toFixed(1)} < 0`);
        if (r.right > lr.right + 0.5 || r.left < lr.left - 0.5 || r.bottom > lr.bottom + 0.5 || r.top < lr.top - 0.5) {
          out.push(`${name} clipped by its tablist`);
        }
      }
      if (list.scrollWidth > list.clientWidth + 0.5) out.push(`tablist scrolls horizontally (${list.scrollWidth} > ${list.clientWidth})`);
    }
    return out;
  });
  expect(problems, `${label}: workspace tabs clipped or off-screen`).toEqual([]);
}

async function assertTouchTargets(page: Page, label: string) {
  const small = await page.evaluate(() => {
    const out: string[] = [];
    const sel = "button, select, input:not([type=hidden]), textarea, a[href], [role=tab], [role=button]";
    document.querySelectorAll<HTMLElement>(sel).forEach((el) => {
      const style = getComputedStyle(el);
      if (style.visibility === "hidden" || style.display === "none") return;
      if (el.closest("[hidden], [aria-hidden=true], .sr-only-focusable")) return;
      const r = el.getBoundingClientRect();
      if (r.width === 0 || r.height === 0) return;
      // Inline prose links are exempt under WCAG 2.5.8 (inline exception); block controls are not.
      if (el.tagName === "A" && style.display === "inline") return;
      if (r.width < 43.5 || r.height < 43.5) {
        const name = el.getAttribute("aria-label") || el.textContent?.trim().slice(0, 32) || el.id || el.tagName;
        out.push(`${el.tagName.toLowerCase()} "${name}" ${r.width.toFixed(1)}x${r.height.toFixed(1)}`);
      }
    });
    return out;
  });
  expect(small, `${label}: interactive controls smaller than 44x44`).toEqual([]);
}

/** Computed WCAG 2.2 AA text contrast audit over visible text nodes (resolves oklch via canvas). */
async function contrastViolations(page: Page): Promise<string[]> {
  return page.evaluate(() => {
    const canvas = document.createElement("canvas");
    canvas.width = 1;
    canvas.height = 1;
    const ctx = canvas.getContext("2d", { willReadFrequently: true })!;
    const toRgba = (css: string): [number, number, number, number] => {
      ctx.clearRect(0, 0, 1, 1);
      ctx.fillStyle = "rgba(0,0,0,0)";
      ctx.fillStyle = css;
      ctx.fillRect(0, 0, 1, 1);
      const d = ctx.getImageData(0, 0, 1, 1).data;
      return [d[0]!, d[1]!, d[2]!, d[3]! / 255];
    };
    const lin = (c: number) => {
      const s = c / 255;
      return s <= 0.04045 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
    };
    const lum = ([r, g, b]: number[]) => 0.2126 * lin(r!) + 0.7152 * lin(g!) + 0.0722 * lin(b!);
    const blend = (fg: [number, number, number, number], bg: [number, number, number]): [number, number, number] => [
      fg[0] * fg[3] + bg[0] * (1 - fg[3]),
      fg[1] * fg[3] + bg[1] * (1 - fg[3]),
      fg[2] * fg[3] + bg[2] * (1 - fg[3]),
    ];
    const backgroundOf = (el: Element): [number, number, number] | null => {
      const layers: Array<[number, number, number, number]> = [];
      for (let n: Element | null = el; n; n = n.parentElement) {
        const cs = getComputedStyle(n);
        if (cs.backgroundImage && cs.backgroundImage !== "none") return null; // cannot audit images reliably
        const c = toRgba(cs.backgroundColor);
        if (c[3] > 0) {
          layers.push(c);
          if (c[3] >= 0.999) break;
        }
      }
      let base: [number, number, number] = [255, 255, 255];
      const root = toRgba(getComputedStyle(document.documentElement).backgroundColor);
      if (root[3] > 0) base = [root[0], root[1], root[2]];
      for (let i = layers.length - 1; i >= 0; i--) base = blend(layers[i]!, base);
      return base;
    };

    const out: string[] = [];
    const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
    const seen = new Set<Element>();
    for (let t = walker.nextNode(); t; t = walker.nextNode()) {
      if (!t.textContent || !t.textContent.trim()) continue;
      const el = t.parentElement;
      if (!el || seen.has(el)) continue;
      seen.add(el);
      if (el.closest("svg, [hidden], [aria-hidden=true], .sr-only, .sr-only-focusable, option")) continue;
      const cs = getComputedStyle(el);
      if (cs.visibility === "hidden" || cs.display === "none" || Number(cs.opacity) === 0) continue;
      if ((el as HTMLButtonElement).disabled || el.closest("[disabled], [aria-disabled=true]")) continue;
      const r = el.getBoundingClientRect();
      if (r.width === 0 || r.height === 0) continue;
      const bg = backgroundOf(el);
      if (!bg) continue;
      const fg = blend(toRgba(cs.color), bg);
      const l1 = lum(fg);
      const l2 = lum(bg);
      const ratio = (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
      const size = parseFloat(cs.fontSize);
      const bold = Number(cs.fontWeight) >= 700;
      const large = size >= 24 || (bold && size >= 18.66);
      const need = large ? 3 : 4.5;
      if (ratio + 0.01 < need) {
        out.push(`${ratio.toFixed(2)}:1 < ${need}:1 "${t.textContent.trim().slice(0, 40)}" <${el.tagName.toLowerCase()} class="${el.className}">`);
      }
    }
    return out;
  });
}

// Screenshots come from one preset; the geometry and a11y floor runs on every preset, so the
// matrix is 4 presets x 4 viewports x 2 themes = 32 combinations, each across all 5 views.
const SCREENSHOT_PROFILE: (typeof PROFILES)[number] = "ethena-compliance-saas";

test.describe("multi-viewport layout, a11y floor, and screenshots", () => {
  for (const profile of PROFILES) {
    for (const vp of VIEWPORTS) {
      for (const theme of THEMES) {
        test(`${profile} ${vp.name} ${theme}: no overflow, no clipping, touch floor, AA contrast`, async ({ page }) => {
          await page.setViewportSize({ width: vp.width, height: vp.height });
          const errors = trackConsoleErrors(page);
          await open(page, `profile=${profile}&theme=${theme}&view=queue`);
          await expect(page.locator("html")).toHaveAttribute("data-theme", theme);
          await expect(page.locator("html")).toHaveAttribute("data-mode", theme === "dark" ? "night" : "day");
          await expect(page.getByTestId("profile-switcher")).toHaveValue(profile);

          // First paint: all five tabs visible and unclipped before any interaction.
          await assertTabsVisible(page, `${profile}/${vp.name}/${theme}/first-paint`);

          for (const view of VIEWS) {
            await page.getByTestId(`tab-${view}`).click();
            await expect(page.getByTestId(`tab-${view}`)).toHaveAttribute("aria-selected", "true");
            const label = `${profile}/${vp.name}/${theme}/${view}`;
            await assertNoHorizontalOverflow(page, label);
            await assertHeaderNotClipped(page, label);
            await assertTabsDoNotOverlap(page, label);
            await assertTabsVisible(page, label);
            if (vp.width <= 768) await assertTouchTargets(page, label);
            const bad = await contrastViolations(page);
            expect(bad, `${label}: WCAG AA contrast violations`).toEqual([]);
          }

          await page.getByTestId("tab-queue").click();
          await expect(page.getByTestId("avg-triage-latency")).toHaveText(/^\d+(m \d{2})?s$/);
          if (profile === SCREENSHOT_PROFILE) {
            await page.evaluate(() => window.scrollTo(0, 0));
            await page.screenshot({ path: join(SHOTS, `${vp.name}-${theme}.png`), fullPage: vp.width < 1440 });
          }
          expect(errors, "console errors").toEqual([]);
        });
      }
    }
  }
});

test.describe("URL and theme sync", () => {
  test("?mode=night, hash routes, and the Day/Night toggle update <html> attributes", async ({ page }) => {
    await page.setViewportSize({ width: 1440, height: 900 });
    await open(page, "profile=doppler-secrets-onboarding&mode=night#webhooks");
    await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
    await expect(page.locator("html")).toHaveAttribute("data-mode", "night");
    await expect(page.getByTestId("tab-webhooks")).toHaveAttribute("aria-selected", "true");
    await page.getByTestId("theme-toggle").click();
    await expect(page.locator("html")).toHaveAttribute("data-theme", "light");
    await expect(page.locator("html")).toHaveAttribute("data-mode", "day");
    await expect(page).toHaveURL(/theme=light/);
  });
});

test.describe("flagship workflows", () => {
  test.beforeEach(async ({ page }) => {
    await page.setViewportSize({ width: 1440, height: 900 });
  });

  test("switches all 4 presets with tenant updates in under 1s", async ({ page }) => {
    const errors = trackConsoleErrors(page);
    await open(page, "profile=ethena-compliance-saas&view=queue");
    const seen = new Set<string>();
    for (const id of [...PROFILES.slice(1), PROFILES[0]]) {
      const before = (await page.getByTestId("tenant-name").first().textContent()) ?? "";
      const t0 = Date.now();
      await page.getByTestId("profile-switcher").selectOption(id);
      await expect(page.getByTestId("tenant-name").first()).not.toHaveText(before, { timeout: 1000 });
      const elapsed = Date.now() - t0;
      expect(elapsed, `${id} switch latency`).toBeLessThan(1000);
      await expect(page).toHaveURL(new RegExp(`profile=${id}`));
      const domain = (await page.getByTestId("tenant-domain").first().textContent()) ?? "";
      expect(domain).toMatch(/\.(invalid|example)\b/);
      seen.add((await page.getByTestId("tenant-name").first().textContent()) ?? "");
    }
    expect(seen.size).toBe(4);
    expect(errors).toEqual([]);
  });

  test("SAML inspect and SCIM reconcile produce deterministic evidence", async ({ page }) => {
    await open(page, "profile=ethena-compliance-saas&view=inspector");
    await page.getByTestId("run-saml").click();
    const saml = page.getByTestId("saml-result");
    await expect(saml).toBeVisible();
    for (const id of ["entity_id", "acs_url", "cert_expiry", "name_id", "clock_skew", "signature"]) {
      await expect(saml.getByTestId(`check-${id}`)).toBeVisible();
    }
    await expect(page.getByTestId("pii-badge")).toBeVisible();

    await page.getByRole("button", { name: "SCIM / HRIS Reconciler" }).click();
    await page.getByTestId("run-scim").click();
    await expect(page.getByTestId("scim-result")).toBeVisible();
    await expect(page.getByTestId("scim-conflict").first()).toBeVisible();
    await page.getByTestId("scim-send-evidence").click();
    await expect(page.getByTestId("tab-comms")).toHaveAttribute("aria-selected", "true");
    await expect(page.getByTestId("evidence-id").first()).toBeVisible();
  });

  test("webhook replay verifies HMAC and builds a 20-line Python repro", async ({ page }) => {
    await open(page, "profile=doppler-secrets-onboarding&view=webhooks");
    await page.getByTestId("run-webhook").click();
    await expect(page.getByTestId("webhook-result")).toBeVisible();
    await expect(page.getByTestId("hmac-match")).toBeVisible();
    await expect(page.getByTestId("repro-lines")).toHaveText(/^20 lines$/);
    await expect(page.getByTestId("repro-script")).toContainText("urllib");
    const [download] = await Promise.all([page.waitForEvent("download"), page.getByTestId("download-repro").click()]);
    expect(download.suggestedFilename()).toBe("repro.py");
    const script = readFileSync(await download.path(), "utf8");
    expect(script.replace(/\n$/, "").split("\n")).toHaveLength(20);
    expect(script).toContain("urllib.request");
    expect(script).toMatch(/\.(invalid|example)/);
    expect(script).not.toMatch(/whsec_|sk_live|BEGIN PRIVATE KEY/);
  });

  test("comms draft, guardrail block, human approval, SHA-256 receipt, chain verification", async ({ page }) => {
    await open(page, "profile=ethena-compliance-saas&view=comms");

    await page.getByTestId("toggle-unverified").click();
    await page.getByTestId("generate-draft").click();
    await expect(page.getByTestId("draft-error")).toContainText(/UNVERIFIED_ROOT_CAUSE|422/);
    await page.getByTestId("toggle-unverified").click();

    await page.getByTestId("generate-draft").click();
    await expect(page.getByTestId("email-body")).toBeVisible();
    await expect(page.getByTestId("escalation")).toBeVisible();
    const wc = (await page.getByTestId("word-count").textContent()) ?? "";
    const words = Number(wc.match(/(\d+)\s*\/\s*150/)?.[1]);
    expect(words).toBeGreaterThan(0);
    expect(words).toBeLessThanOrEqual(150);

    const before = await page.getByTestId("ledger-row").count();
    await page.getByTestId("approver").fill("Onboarding Lead");
    await page.getByTestId("approve").click();
    await expect(page.getByTestId("decision-receipt")).toBeVisible();
    await expect(page.getByTestId("ledger-row")).toHaveCount(before + 1);
    await page.getByTestId("verify-chain").click();
    await expect(page.getByTestId("chain-status")).toHaveText(/Chain Valid: (\d+)\/\1 links verified/);
  });

  test("architecture graph nodes are selectable and the SVG export downloads", async ({ page }) => {
    await open(page, "profile=helpscout-solutions-mcp&view=architecture");
    const view = page.getByTestId("architecture-view");
    await expect(view).toBeVisible();
    for (const id of ["profile", "store", "pii", "saml", "scim", "webhook", "comms", "ledger"]) {
      const node = page.getByTestId(`arch-node-${id}`);
      await node.click();
      await expect(node).toHaveAttribute("aria-pressed", "true");
    }
    await page.getByTestId("arch-node-saml").focus();
    await page.keyboard.press("Enter");
    await expect(page.getByTestId("arch-inspector-title")).toHaveText(/SAML 2\.0 XML Inspector/);

    const [download] = await Promise.all([page.waitForEvent("download"), page.getByTestId("arch-download-svg").click()]);
    expect(download.suggestedFilename()).toMatch(/\.svg$/);
    const file = await download.path();
    const svg = readFileSync(file, "utf8");
    expect(svg).toContain("<svg");
    expect(svg).not.toContain("var(--");
    expect(svg).not.toMatch(/oklch\(/);
  });

  test("captures the 1440x900 Architecture & Proof card", async ({ page }) => {
    await open(page, "profile=ethena-compliance-saas&theme=light&view=architecture");
    await expect(page.getByTestId("architecture-view")).toBeVisible();
    await page.evaluate(() => document.fonts.ready);
    for (const id of ["arch-eval-panel", "arch-proof-panel", "arch-inspector"]) {
      const box = await page.getByTestId(id).boundingBox();
      expect(box, `${id} rendered`).not.toBeNull();
      expect(box!.y + box!.height, `${id} fits above the 900px fold`).toBeLessThanOrEqual(900);
    }
    const out = join(SHOTS, "architecture-card.png");
    await page.screenshot({ path: out, fullPage: false });
    const target = process.env.ARCH_CARD_OUT;
    if (target) {
      const abs = resolve(process.cwd(), target);
      mkdirSync(dirname(abs), { recursive: true });
      copyFileSync(out, abs);
    }
  });
});
