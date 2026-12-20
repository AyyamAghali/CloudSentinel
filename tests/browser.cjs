const { chromium } = require("playwright");
const assert = require("node:assert/strict");
(async () => {
  const browser = await chromium.launch({ headless: true });
  try {
    const page = await browser.newPage({
      viewport: { width: 1380, height: 920 },
    });
    page.on("pageerror", (e) => {
      throw e;
    });
    page.on("console", (msg) => {
      if (msg.type() === "error") console.log(msg.text());
    });
    await page.goto(process.argv[2] || "http://127.0.0.1:4173", {
      waitUntil: "networkidle",
    });
    await page.screenshot({ path: "dist/desktop.png", fullPage: true });
    await page.setViewportSize({ width: 390, height: 844 });
    await page.screenshot({ path: "dist/mobile.png", fullPage: true });
    const btn = (name) => page.getByRole("button", { name, exact: true });
    await btn("Start scan").click({ timeout: 3000 });
    await page.getByText("Copy command").waitFor({ timeout: 3000 });
    await page.getByLabel("AWS region").fill("bad; exit");
    assert(await btn("Copy command").isDisabled());
    await btn("Import report").last().click();
    const upload = async (value) =>
      page
        .locator("input[type=file]")
        .setInputFiles({
          name: "scan.json",
          mimeType: "application/json",
          buffer: Buffer.from(JSON.stringify(value)),
        });
    await upload({ x: 1 });
    await page.getByRole("alert").waitFor({ timeout: 3000 });
    const r = {
      schema: "cloudsentinel/1",
      account: "123456789012",
      region: "eu-west-1",
      scannedAt: "2026-09-10T00:00:00Z",
      results: [
        { id: "IAM.1", resource: "Root", status: "fail", evidence: "MFA off" },
      ],
      errors: [],
    };
    await page.getByRole("checkbox").check();
    await upload(r);
    await page.getByText("0%", { exact: true }).waitFor({ timeout: 3000 });
    await page.reload();
    await page.getByText("Priority findings").waitFor({ timeout: 3000 });
    await btn("New scan").click();
    await btn("Import JSON").click();
    await upload({
      ...r,
      scannedAt: "2026-09-11T00:00:00Z",
      results: [{ ...r.results[0], status: "pass", evidence: "MFA on" }],
    });
    await page.getByText(/1 verified fixes/).waitFor({ timeout: 3000 });
    await btn("Export").click();
    const download = page.waitForEvent("download");
    await btn("CSV with guidance").click();
    assert((await download).suggestedFilename().endsWith(".csv"));
    await btn("Close").click();
    await btn("View all").click();
    await page.getByPlaceholder("Search controls").fill("root account");
    await page.getByText("Root account MFA").click();
    await page.getByText("Remediation", { exact: true }).waitFor();
    assert(
      await page.evaluate(
        () => document.documentElement.scrollWidth <= innerWidth,
      ),
    );
    console.log("Browser workflow passed");
  } finally {
    await browser.close();
  }
})().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
