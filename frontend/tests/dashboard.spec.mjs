import { execFile, spawn } from "node:child_process";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { promisify } from "node:util";
import { expect, test } from "@playwright/test";

const exec = promisify(execFile);

if (process.env.STACKPARITY_TEST_BROWSER) {
  test.use({ launchOptions: { executablePath: process.env.STACKPARITY_TEST_BROWSER } });
}

async function availablePort() {
  const probe = createServer();
  await new Promise((resolve, reject) => {
    probe.once("error", reject);
    probe.listen(0, "127.0.0.1", resolve);
  });
  const { port } = probe.address();
  await new Promise(resolve => probe.close(resolve));
  return port;
}

test("dashboard follows real scans and displays the persisted remediation outcome", async ({ page, context, request }) => {
  test.setTimeout(90_000);
  const bin = process.env.STACKPARITY_TEST_BIN || "stackparity";
  const work = await mkdtemp(join(tmpdir(), "stackparity-browser-"));
  const repo = join(work, "review project");
  const secondRepo = join(work, "later project");
  const source = join(repo, "app.py");
  const original = "import yaml\n\ndef load(data):\n    return yaml.load(data)\n";
  const env = {
    ...process.env,
    STACKPARITY_HOME: join(work, "state"),
    GIT_AUTHOR_NAME: "Fixture",
    GIT_COMMITTER_NAME: "Fixture",
    GIT_AUTHOR_EMAIL: "fixture@example.invalid",
    GIT_COMMITTER_EMAIL: "fixture@example.invalid",
  };
  const errors = [];
  page.on("pageerror", error => errors.push(error.message));
  let server;
  try {
    await mkdir(repo);
    await mkdir(secondRepo);
    await writeFile(source, original);
    await writeFile(join(repo, "requirements.txt"), "dashboard-fixture==1.2.3\n");
    await writeFile(join(repo, "Dockerfile"), "FROM python:latest\n");
    await writeFile(join(secondRepo, "requirements.txt"), "later-fixture==2.0.0\nanother-fixture==3.0.0\n");
    for (const args of [["init", "-q"], ["config", "core.autocrlf", "false"], ["add", "."], ["commit", "-qm", "fixture"]]) {
      await exec("git", args, { cwd: repo, env });
    }

    const port = await availablePort();
    const url = `http://127.0.0.1:${port}`;
    server = spawn(bin, ["dashboard", "--no-browser", "--port", String(port)], { cwd: work, env, stdio: "inherit" });
    let startupError;
    server.on("error", error => { startupError = error; });
    await expect.poll(async () => {
      if (startupError) throw startupError;
      return (await request.get(`${url}/api/health`).catch(() => null))?.ok();
    }).toBe(true);

    await page.goto(url);
    await expect(page.getByRole("heading", { name: "No scan yet" })).toBeVisible();
    await page.getByLabel("Local repository").fill(repo);
    await page.getByLabel("Offline scan").check();
    const job = page.waitForResponse(response => response.url().endsWith("/api/job") && response.request().method() === "POST");
    await page.getByRole("button", { name: "Start scan" }).click();
    expect((await job).status()).toBe(202);
    await expect(page.getByText("SBOM Packages", { exact: true })).toBeVisible({ timeout: 20_000 });
    const scan = await (await request.get(`${url}/api/scans/latest`)).json();
    const scanUrl = `${url}/api/scans/${scan.repo.scan_id}`;
    const card = label => page.getByText(label, { exact: true }).locator("..");
    const cardValue = (label, value) => card(label).getByText(String(value), { exact: true });
    const openTab = name => page.getByRole("navigation").getByRole("button", { name }).click();
    expect(scan.view.coverage.vulnerability.state).toBe("not_assessed");
    await expect(cardValue("Advisory Findings", "n/a")).toBeVisible();
    await expect(cardValue("SBOM Packages", scan.view.counts.components)).toBeVisible();

    await openTab("Vulnerabilities");
    await expect(page.getByText(/Vulnerabilities not assessed: Offline scan/)).toBeVisible();
    await openTab("SBOM Explorer");
    await expect(page.getByRole("row", { name: /dashboard-fixture.*1\.2\.3/ })).toBeVisible();
    await openTab("Dependency Graph");
    await expect(cardValue("Graph Nodes", scan.view.counts.graph_nodes)).toBeVisible();
    await expect(cardValue("Dependency Edges", scan.view.counts.graph_edges)).toBeVisible();
    await openTab("Non-CVE & Changes");
    const sourceFinding = scan.view.non_cve.findings.find(finding => finding.file === "app.py");
    expect(sourceFinding).toBeDefined();
    await page.getByRole("button").filter({ hasText: sourceFinding.title }).click();
    await expect(page.getByText(`${sourceFinding.category_label} · ${sourceFinding.rule_id}`, { exact: true })).toBeVisible();
    await openTab("Pipeline & Containers");
    expect(scan.view.counts.pipeline).toBeGreaterThan(0);
    await expect(cardValue("Pipeline Findings", scan.view.counts.pipeline)).toBeVisible();
    await expect(page.getByRole("button", { name: /DF001/ })).toBeVisible();
    await openTab("Reports & Exports");
    const download = page.waitForEvent("download");
    await page.getByRole("link", { name: "CycloneDX SBOM (JSON)" }).click();
    expect(JSON.parse(await readFile(await (await download).path(), "utf8")))
      .toEqual(await (await request.get(`${scanUrl}/export/sbom`)).json());
    await openTab("Diagnostics");
    const diagnostics = await (await request.get(`${url}/api/diagnostics`)).json();
    await expect(page.getByText(new RegExp(`Python ${diagnostics.python} on ${diagnostics.platform}`))).toBeVisible();

    await openTab("Remediation");
    const candidate = scan.remediation_lifecycle.find(item => item.diff?.includes("yaml.safe_load"));
    expect(candidate).toBeDefined();
    await page.getByRole("button", { name: new RegExp(candidate.id) }).click();
    await page.getByRole("button", { name: "Approve", exact: true }).click();
    await page.getByRole("button", { name: "Validate approved" }).click();
    await expect(page.getByText(/Validation: partially_validated_no_tests/)).toBeVisible({ timeout: 20_000 });
    expect(await readFile(source, "utf8")).toBe(original);
    await page.getByRole("button", { name: "Apply to working tree" }).click();
    await expect.poll(async () => readFile(source, "utf8")).toBe(original);
    page.once("dialog", dialog => dialog.accept());
    await page.getByRole("button", { name: "Apply to working tree" }).click();
    await expect(cardValue("Applied to checkout", 1)).toBeVisible({ timeout: 20_000 });
    expect(await readFile(source, "utf8")).toBe(original.replace("yaml.load", "yaml.safe_load"));
    const applied = await (await request.get(scanUrl)).json();
    expect(applied.remediation_lifecycle.find(item => item.id === candidate.id).status.state).toBe("applied");
    expect(Object.values(applied.remediation_runs).some(run => run.status === "partially_validated_no_tests")).toBe(true);

    // A pinned scan keeps showing the same result while another dashboard follows the newest scan.
    await page.goto(`${url}/?scan=${scan.repo.scan_id}`);
    await openTab("SBOM Explorer");
    await expect(page.getByRole("row", { name: /dashboard-fixture/ })).toBeVisible();
    const following = await context.newPage();
    await following.goto(url);
    await following.getByRole("navigation").getByRole("button", { name: "SBOM Explorer" }).click();
    await expect(following.getByRole("row", { name: /dashboard-fixture/ })).toBeVisible();
    await exec(bin, ["run", secondRepo, "--offline", "--non-interactive"], { cwd: work, env });
    await expect(following.getByRole("row", { name: /later-fixture/ })).toBeVisible();
    const later = await (await request.get(`${url}/api/scans/latest`)).json();
    expect(later.view.counts.components).toBe(2);
    await following.getByRole("navigation").getByRole("button", { name: "Overview" }).click();
    await expect(following.getByText("SBOM Packages", { exact: true }).locator("..").getByText("2", { exact: true })).toBeVisible();
    await expect(page.getByRole("row", { name: /dashboard-fixture/ })).toBeVisible();
    expect(errors).toEqual([]);
  } finally {
    if (server?.pid && server.exitCode === null && server.signalCode === null) {
      await new Promise(resolve => {
        server.once("exit", resolve);
        server.kill();
      });
    }
    await rm(work, { recursive: true, force: true, maxRetries: 6, retryDelay: 200 });
  }
});
