import { expect, test, type Page } from "@playwright/test";
import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

// Craft QA capture: five reference PNGs plus qa-craft/audit.json with console errors, horizontal
// overflow, right-edge clipped header controls, sub-44px mobile touch targets, and dash violations.

const HERE = dirname(fileURLToPath(import.meta.url));
const OUT = join(HERE, "..", "qa-craft");
mkdirSync(OUT, { recursive: true });

interface Capture {
  file: string;
  width: number;
  height: number;
  theme: "light" | "dark";
  view: "queue" | "inspector";
  mobile: boolean;
}

const CAPTURES: Capture[] = [
  { file: "1440x900-light-queue.png", width: 1440, height: 900, theme: "light", view: "queue", mobile: false },
  { file: "1440x900-dark-queue.png", width: 1440, height: 900, theme: "dark", view: "queue", mobile: false },
  { file: "1440x900-light-inspector.png", width: 1440, height: 900, theme: "light", view: "inspector", mobile: false },
  { file: "390x844-light-queue.png", width: 390, height: 844, theme: "light", view: "queue", mobile: true },
  { file: "390x844-dark-queue.png", width: 390, height: 844, theme: "dark", view: "queue", mobile: true },
];

async function measure(page: Page, mobile: boolean) {
  return page.evaluate((isMobile) => {
    const vw = window.innerWidth;
    const overflow = Math.max(0, document.documentElement.scrollWidth - vw);
    const clipped: string[] = [];
    document.querySelector('[data-testid="topbar"]')?.querySelectorAll<HTMLElement>("button, select, a, input, [role=button], [role=tab]").forEach((el) => {
      const r = el.getBoundingClientRect();
      if (r.width === 0 || r.height === 0) return;
      if (r.right > vw + 0.5 || r.left < -0.5) clipped.push(`${el.tagName.toLowerCase()} ${el.textContent?.trim().slice(0, 24)} right=${r.right.toFixed(1)}`);
    });
    const small: string[] = [];
    if (isMobile) {
      document.querySelectorAll<HTMLElement>("button, select, input:not([type=hidden]), textarea, a[href], [role=tab], [role=button]").forEach((el) => {
        const cs = getComputedStyle(el);
        if (cs.visibility === "hidden" || cs.display === "none") return;
        if (el.closest("[hidden], [aria-hidden=true], .sr-only-focusable")) return;
        const r = el.getBoundingClientRect();
        if (r.width === 0 || r.height === 0) return;
        if (el.tagName === "A" && cs.display === "inline") return;
        if (r.width < 43.5 || r.height < 43.5) small.push(`${el.tagName.toLowerCase()} "${(el.getAttribute("aria-label") || el.textContent || "").trim().slice(0, 32)}" ${r.width.toFixed(1)}x${r.height.toFixed(1)}`);
      });
    }
    // Visible UI copy only: payload wells (pre, code, textarea) may legitimately contain operators.
    const dashes: string[] = [];
    const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
    for (let t = walker.nextNode(); t; t = walker.nextNode()) {
      const el = t.parentElement;
      if (!el || el.closest("pre, code, textarea, script, style, svg")) continue;
      const text = t.textContent ?? "";
      if (/[—–]| - /.test(text)) dashes.push(text.trim().slice(0, 60));
    }
    const header = document.querySelector('[data-testid="topbar"]')?.getBoundingClientRect().height ?? 0;
    return { horizontal_overflow_px: overflow, clipped_header_controls: clipped, small_touch_targets: small, dash_violations: dashes, header_height_px: Math.round(header) };
  }, mobile);
}

test("craft QA captures and audit.json", async ({ page }) => {
  test.setTimeout(180_000);
  const results: Array<Record<string, unknown>> = [];
  let mode = "unknown";
  for (const c of CAPTURES) {
    await page.setViewportSize({ width: c.width, height: c.height });
    const errors: string[] = [];
    page.removeAllListeners("console");
    page.removeAllListeners("pageerror");
    page.on("console", (msg) => {
      if (msg.type() !== "error") return;
      let path = "";
      try {
        path = new URL(msg.location().url).pathname;
      } catch {
        path = "";
      }
      // Static preview only: the one-time /api/health probe 404/405s before the in-browser engine takes over.
      if (path === "/api/health" && /status of 40[45]\b/.test(msg.text())) return;
      errors.push(msg.text());
    });
    page.on("pageerror", (e) => errors.push(`pageerror: ${e.message}`));
    await page.goto(`/?profile=ethena-compliance-saas&theme=${c.theme}&view=${c.view}`);
    await expect(page.getByTestId("topbar")).toBeVisible();
    await expect(page.getByTestId("lab-controls")).toHaveAttribute("data-api-mode", /^(live|standalone)$/);
    mode = (await page.getByTestId("lab-controls").getAttribute("data-api-mode")) ?? mode;
    if (c.view === "queue") await expect(page.getByTestId("alert-row").first()).toBeVisible();
    if (c.view === "inspector") {
      await page.getByTestId("run-saml").click();
      await expect(page.getByTestId("saml-result")).toBeVisible();
    }
    await page.evaluate(() => document.fonts.ready);
    await page.evaluate(() => window.scrollTo(0, 0));
    await page.waitForTimeout(200);
    const m = await measure(page, c.mobile);
    await page.screenshot({ path: join(OUT, c.file), fullPage: c.mobile });
    results.push({ ...c, console_errors: errors, ...m });
  }

  const sum = (k: string) => results.reduce((n, r) => n + (Array.isArray(r[k]) ? (r[k] as unknown[]).length : Number(r[k] ?? 0)), 0);
  const audit = {
    generated_at: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
    base_url: test.info().project.use.baseURL,
    api_mode: mode,
    totals: {
      console_errors: sum("console_errors"),
      horizontal_overflow: results.filter((r) => Number(r["horizontal_overflow_px"]) > 0).length,
      clipped_header_controls: sum("clipped_header_controls"),
      mobile_touch_targets_below_44px: sum("small_touch_targets"),
      dash_violations: sum("dash_violations"),
    },
    captures: results,
  };
  writeFileSync(join(OUT, "audit.json"), JSON.stringify(audit, null, 2) + "\n");
  expect(audit.totals).toEqual({
    console_errors: 0,
    horizontal_overflow: 0,
    clipped_header_controls: 0,
    mobile_touch_targets_below_44px: 0,
    dash_violations: 0,
  });
  for (const r of results) if (!r["mobile"]) expect(Number(r["header_height_px"]), `${r["file"]} header height`).toBeLessThanOrEqual(56);
});
