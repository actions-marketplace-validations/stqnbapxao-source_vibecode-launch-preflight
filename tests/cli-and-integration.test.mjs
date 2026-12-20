import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { afterEach, describe, it } from "node:test";
import { CHECKLIST_ITEMS, PreflightCommand } from "../src/index.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");
const BIN_PATH = path.join(REPO_ROOT, "bin", "vibecode-launch-preflight.mjs");

const tmpDirs = [];

function makeTempDir() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "vlp-cli-"));
  tmpDirs.push(dir);
  return dir;
}

function runCli(args, cwd = REPO_ROOT) {
  return spawnSync(process.execPath, [BIN_PATH, ...args], {
    cwd,
    encoding: "utf8"
  });
}

afterEach(() => {
  while (tmpDirs.length > 0) {
    fs.rmSync(tmpDirs.pop(), { recursive: true, force: true });
  }
});

describe("CLI, Integration & Security Invariants", () => {
  it("contains exactly 30 checklist items (6 per category)", () => {
    assert.equal(CHECKLIST_ITEMS.length, 30);
    const counts = {};
    for (const item of CHECKLIST_ITEMS) {
      counts[item.category] = (counts[item.category] ?? 0) + 1;
    }
    assert.deepEqual(counts, {
      secrets: 6,
      "supabase-rls": 6,
      "deploy-config": 6,
      "seo-llmo": 6,
      "jsx-a11y": 6
    });
  });

  it("audits examples/clean-app with score 30/30 and exit code 0", () => {
    const proc = runCli(["examples/clean-app", "--format", "json"]);
    assert.equal(proc.status, 0);
    const data = JSON.parse(proc.stdout);
    assert.equal(data.ok, true);
    assert.equal(data.summary.score, 30);
    assert.equal(data.summary.max_score, 30);
    assert.equal(data.summary.findings_count, 0);
  });

  it("audits examples/broken-app with exit code 1 and findings across all 5 categories", () => {
    const proc = runCli(["examples/broken-app", "--json"]);
    assert.equal(proc.status, 1);
    const data = JSON.parse(proc.stdout);
    assert.equal(data.ok, false);
    assert.equal(data.summary.score, 1);
    assert.ok(data.summary.errors_count > 0);
    assert.ok(data.summary.warnings_count > 0);
    for (const cat of Object.keys(data.summary.categories)) {
      assert.ok(data.summary.categories[cat].checks_failed > 0, `Expected findings in ${cat}`);
    }
  });

  it("renders PR-ready Markdown table with Score (X/30), severity counts, file:line, and remediation hints", () => {
    const proc = runCli(["examples/broken-app", "--format", "markdown"]);
    assert.equal(proc.status, 1);
    assert.match(proc.stdout, /Score \(1\/30\)/);
    assert.match(proc.stdout, /\| Rule \| Severity \| Location \| Issue \| Remediation Hint \|/);
    assert.match(proc.stdout, /`components\/BrokenPanel\.tsx:\d+`/);
  });

  it("respects --fail-on error and --fail-on none policies", () => {
    const dir = makeTempDir();
    fs.writeFileSync(path.join(dir, "package.json"), JSON.stringify({ dependencies: { next: "15.0.0" } }));
    // Only warnings (no errors) when checking deploy-config with ignoreBuildErrors + missing headers
    fs.writeFileSync(path.join(dir, "next.config.mjs"), "export default { typescript: { ignoreBuildErrors: true } };\n");

    const warnOnlyAny = runCli([dir, "--only", "deploy-config", "--fail-on", "any"]);
    assert.equal(warnOnlyAny.status, 1);

    const warnOnlyError = runCli([dir, "--only", "deploy-config", "--fail-on", "error"]);
    assert.equal(warnOnlyError.status, 0);

    const brokenNone = runCli(["examples/broken-app", "--fail-on", "none"]);
    assert.equal(brokenNone.status, 0);
  });

  it("supports --checklist in text, json, and markdown formats", () => {
    const proc = runCli(["--checklist", "--format", "json"]);
    assert.equal(proc.status, 0);
    const data = JSON.parse(proc.stdout);
    assert.equal(data.total_checks, 30);
    assert.equal(data.checklist.length, 30);
  });

  it("exits 2 with structured next_step JSON when passed a remote https:// URL", () => {
    const proc = runCli(["https://example.com", "--format", "json"]);
    assert.equal(proc.status, 2);
    const data = JSON.parse(proc.stdout);
    assert.equal(data.ok, false);
    assert.equal(data.exit_code, 2);
    assert.equal(data.error.code, "REMOTE_URL_UNSUPPORTED_OFFLINE");
    assert.equal(data.error.local_workaround_viable, false);
    assert.ok(typeof data.error.boundary_reason === "string" && data.error.boundary_reason.length > 20);
    assert.equal(data.error.next_step.mcp_tool, "structmint_localized_font_fallback_map");
    assert.equal(data.error.next_step.apify_actor, "structmint/localized-font-fallback-map");
    assert.equal(data.error.next_step.mcp_endpoint, "https://structmint-mcp.denkiz-aurora-web.workers.dev/mcp");
    assert.equal(data.error.next_step.estimated_cost_usd, 0);
    assert.equal(data.error.next_step.maxTotalChargeUsd, 0.01);
    assert.equal(data.error.next_step.docs, "docs/CLOUD_APIFY.md");
  });

  it("enforces fs.realpathSync / samefile overwrite guard on --output (including symlinks)", () => {
    const dir = makeTempDir();
    const targetFile = path.join(dir, "next.config.mjs");
    fs.writeFileSync(targetFile, "export default {};\n");
    const symlinkReport = path.join(dir, "symlink-out.md");
    fs.symlinkSync(targetFile, symlinkReport);

    const directCollision = runCli([dir, "--only", "deploy-config", "--format", "markdown", "--output", targetFile]);
    assert.equal(directCollision.status, 2);
    assert.match(directCollision.stderr, /UNSAFE_OUTPUT_COLLISION/);

    const symlinkCollision = runCli([dir, "--only", "deploy-config", "--format", "markdown", "--output", symlinkReport]);
    assert.equal(symlinkCollision.status, 2);

    const safeOut = path.join(dir, "reports", "preflight.md");
    const safeRun = runCli([dir, "--only", "deploy-config", "--format", "markdown", "--output", safeOut, "--fail-on", "none"]);
    assert.equal(safeRun.status, 0);
    assert.ok(fs.readFileSync(safeOut, "utf8").includes("Score"));
  });

  it("validates invalid flags, missing targets, <2KB agent docs, and zero ${{ inputs.* }} inside action.yml run:", () => {
    const missing = runCli(["./does-not-exist-dir", "--json"]);
    assert.equal(missing.status, 2);
    assert.equal(JSON.parse(missing.stdout).error.code, "TARGET_NOT_FOUND");

    const badArg = runCli(["--unknown-flag"]);
    assert.equal(badArg.status, 2);

    // PreflightCommand programmatic test
    let out = "";
    const cmd = new PreflightCommand({
      stdout: { write: (s) => { out += s; } },
      stderr: { write: () => {} }
    });
    const ec = cmd.run(["--only", "invalid-cat", "--json"]);
    assert.equal(ec, 2);
    assert.equal(JSON.parse(out).error.code, "INVALID_ARGUMENTS");

    const agentsSize = fs.statSync(path.join(REPO_ROOT, "AGENTS.md")).size;
    const claudeSize = fs.statSync(path.join(REPO_ROOT, "CLAUDE.md")).size;
    assert.ok(agentsSize < 2048, `AGENTS.md too large: ${agentsSize} bytes`);
    assert.ok(claudeSize < 2048, `CLAUDE.md too large: ${claudeSize} bytes`);

    const actionYml = fs.readFileSync(path.join(REPO_ROOT, "action.yml"), "utf8");
    const runIndex = actionYml.indexOf("run: |");
    assert.ok(runIndex !== -1);
    const runSection = actionYml.slice(runIndex);
    assert.equal(/\$\{\{\s*inputs\./.test(runSection), false, "Found unsafe ${{ inputs.* }} inside action.yml run:");
  });
});
