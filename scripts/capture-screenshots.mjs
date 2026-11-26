import { createRequire } from "node:module";
import { spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

const require = createRequire("/Users/mac/.npm-global/lib/node_modules/playwright/package.json");
const { chromium } = require("/Users/mac/.npm-global/lib/node_modules/playwright");

const ROOT = path.resolve(import.meta.dirname, "..");
const SCREENSHOT_DIR = path.join(ROOT, "docs", "screenshots");
fs.mkdirSync(SCREENSHOT_DIR, { recursive: true });

async function waitForUrl(url, timeoutMs = 20000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    try {
      const res = await fetch(url);
      if (res.ok) return;
    } catch {
      // retry
    }
    await new Promise((r) => setTimeout(r, 300));
  }
  throw new Error(`Timed out waiting for ${url}`);
}

async function main() {
  const gateway = spawn("node", ["packages/gateway/dist/server.js"], {
    cwd: ROOT,
    env: { ...process.env, PORT: "4040" },
    stdio: "pipe",
  });

  const web = spawn("npm", ["--workspace", "packages/web", "run", "dev", "--", "--host", "127.0.0.1", "--port", "5173", "--strictPort"], {
    cwd: ROOT,
    env: process.env,
    stdio: "pipe",
  });

  try {
    await waitForUrl("http://127.0.0.1:4040/health");
    await waitForUrl("http://127.0.0.1:5173");

    const browser = await chromium.launch({
      executablePath: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
      headless: true,
    });

    const page = await browser.newPage({ viewport: { width: 1440, height: 900 } });
    await page.goto("http://127.0.0.1:5173", { waitUntil: "networkidle" });

    // Wait for live Testnet badge verification and chain snapshot to populate
    await page.waitForSelector(".check-grid", { timeout: 15000 });
    await page.waitForTimeout(800);
    await page.screenshot({
      path: path.join(SCREENSHOT_DIR, "01-gateway-live-badge.png"),
      fullPage: true,
    });

    // Run Verified x402 Call
    const runX402Btn = page.getByRole("button", { name: /Run Verified x402 Call/i });
    await runX402Btn.click();
    await page.waitForSelector(".rule-item.pass", { timeout: 15000 });
    await page.waitForTimeout(600);
    await page.screenshot({
      path: path.join(SCREENSHOT_DIR, "02-x402-zkp-settled.png"),
      fullPage: true,
    });

    // Switch to Breaker Lab and run all 5 attacks
    await page.getByRole("button", { name: /Adversarial Breaker Lab/i }).click();
    await page.getByRole("button", { name: /Run All 5 Attacks/i }).click();
    await page.waitForFunction(
      () => document.querySelectorAll(".attack-card .pill-live").length === 5,
      null,
      { timeout: 15000 },
    );
    await page.waitForTimeout(500);
    await page.screenshot({
      path: path.join(SCREENSHOT_DIR, "03-breaker-lab-5-attacks.png"),
      fullPage: true,
    });

    // Switch to EU AI Act Art. 12 Ledger
    await page.getByRole("button", { name: /EU AI Act Art\. 12 Ledger/i }).click();
    await page.waitForSelector(".audit-table tbody tr", { timeout: 10000 });
    await page.waitForTimeout(500);
    await page.screenshot({
      path: path.join(SCREENSHOT_DIR, "04-article12-ledger.png"),
      fullPage: true,
    });

    await browser.close();
    console.log("Captured all 4 screenshots to", SCREENSHOT_DIR);
  } finally {
    gateway.kill("SIGTERM");
    web.kill("SIGTERM");
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
