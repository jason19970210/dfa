/** Optional real-browser verification. Install Playwright in a separate test directory. */
import { strict as assert } from "node:assert";
import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const playwright = createRequire(import.meta.url)("playwright");
const engines = process.argv.slice(2);
if (!engines.length) engines.push("chromium", "firefox", "webkit");
assert(engines.every((name) => ["chromium", "firefox", "webkit"].includes(name)));
const exercise = fileURLToPath(new URL("../examples/demo.mjs", import.meta.url));

async function check(browser, info, width, height) {
  const phone = width < 820;
  const page = await browser.newPage({ viewport: { width, height }, serviceWorkers: "block" });
  const errors = [];
  page.setDefaultTimeout(10000);
  page.on("console", (m) => {
    if (m.type() === "error") errors.push(m.text());
  });
  page.on("pageerror", (error) => errors.push(String(error)));
  page.on("request", (request) => {
    if (request.url() !== pathToFileURL(info.review).href) errors.push("Unexpected external request");
  });
  await page.route(/^https?:/, (route) => route.abort());
  await page.goto(pathToFileURL(info.review).href);
  const text = (selector) => page.locator(selector).textContent();
  const total = async (n) => assert.equal(await text("#total"), String(n));
  const nav = async () => {
    if ((await page.isVisible("#menu")) && !(await page.isVisible("#nav"))) await page.click("#menu");
  };
  const pick = async (s, title) => {
    await nav();
    await page
      .locator("#" + s + " button")
      .filter({ hasText: title })
      .first()
      .click();
  };
  await total(58);
  assert(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth));
  await page.click("#next");
  assert.match(await text("#pageCount"), /41.+58/);
  await page.click("#back");
  await page.locator("#bars button:not(:disabled)").first().click();
  assert(await page.isVisible("#reset"), "The first time bucket can be cleared");
  assert(Number(await text("#total")) < 58);
  await page.click("#clearBucket");
  await page.selectOption("#platform", "android");
  await total(4);
  assert(!(await page.isVisible("#chart")));
  await page.click("#reset");
  await page.fill("#search", "Index job 42");
  await page.waitForFunction(() => document.getElementById("total").textContent === "1");
  await page.click("#items tr:first-child");
  assert.match(await text("#details"), /42 retried/);
  if (phone) await page.click("#closeDetails");
  await pick("labels", "Crash review");
  await total(2);
  await page.click("#items tr:first-child");
  await page.locator("#details dd").filter({ hasText: "org.example.atlas" }).getByRole("button").first().click();
  await total(3);
  await pick("views", "Findings");
  await page.click("#items tr:first-child");
  await page.locator("#details button").filter({ hasText: "Atlas-desktop.ips" }).click();
  assert.match(await text("#details"), /Atlas Desktop/);
  if (phone) await page.click("#closeDetails");
  await pick("views", "Evidence");
  await total(5);
  await pick("views", "Run history");
  await total(5);
  await nav();
  await page.click("#integrity");
  assert(await page.locator("dialog").isVisible());
  await page.keyboard.press("Escape");
  await page.emulateMedia({ media: "print" });
  assert(await page.isVisible("#paper"));
  assert(!(await page.isVisible("#desk")));
  const fileHeading = page.locator("#paper section h3").filter({ hasText: "Atlas-mobile.ips" }).first();
  assert.equal(
    await fileHeading.evaluate((elem) => getComputedStyle(elem).textTransform),
    "none",
    "Preserve filename case",
  );
  const paper = await text("#paper");
  assert(paper.includes(info.tipHash));
  assert.match(paper, /Row SHA-256 · [a-f0-9]{64}/);
  assert.match(paper, /Manifest SHA-256 · [a-f0-9]{64}/);
  assert.deepEqual(errors, []);
  await page.close();
}

const home = mkdtempSync(join(tmpdir(), "dfa-viewer-"));
try {
  const info = JSON.parse(
    execFileSync(process.execPath, [exercise], {
      env: { ...process.env, DFA_HOME: home },
      encoding: "utf8",
    }),
  );
  for (const name of engines) {
    const browser = await playwright[name].launch({
      headless: true,
      executablePath: process.env["DFA_TEST_" + name.toUpperCase()],
    });
    try {
      for (const [width, height] of [
        [1440, 900],
        [1024, 768],
        [390, 844],
      ]) {
        await check(browser, info, width, height);
        console.log(name, browser.version(), width, height, "passed");
      }
    } finally {
      await browser.close();
    }
  }
} finally {
  rmSync(home, { recursive: true, force: true });
}
