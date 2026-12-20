import { CATEGORIES, CHECKLIST_ITEMS } from "./models.mjs";
import { TOOL_VERSION } from "./preflight-auditor.mjs";

/**
 * Escape Markdown table cell delimiters and newlines.
 * @param {string} value Raw cell text.
 * @returns {string}
 */
function escapeMdCell(value) {
  return String(value).replace(/\|/g, "\\|").replace(/\r?\n/g, " ");
}

/**
 * Renders audit results, the 30-point checklist, and structured errors in text, JSON, and Markdown formats.
 */
export class ReportRenderer {
  /**
   * Render an audit result object in the requested format.
   * @param {Record<string, any>} result Audit result returned by PreflightAuditor.audit().
   * @param {"text"|"json"|"markdown"} format Output format.
   * @returns {string}
   */
  renderAudit(result, format) {
    if (format === "json") {
      return JSON.stringify(result, null, 2);
    }
    if (format === "markdown") {
      return this.#renderAuditMarkdown(result);
    }
    return this.#renderAuditText(result);
  }

  /**
   * Render the 30-point checklist in the requested format.
   * @param {"text"|"json"|"markdown"} format Output format.
   * @param {import("./models.mjs").CategoryId[]|null} [activeCategories=null] Optional filtered category list.
   * @returns {string}
   */
  renderChecklist(format, activeCategories = null) {
    const activeSet = activeCategories ? new Set(activeCategories) : null;
    const items = activeSet ? CHECKLIST_ITEMS.filter((i) => activeSet.has(i.category)) : CHECKLIST_ITEMS;

    if (format === "json") {
      return JSON.stringify(
        {
          tool: "vibecode-launch-preflight",
          version: TOOL_VERSION,
          ok: true,
          total_checks: items.length,
          categories: CATEGORIES,
          checklist: items
        },
        null,
        2
      );
    }

    if (format === "markdown") {
      const lines = [
        `# Vibecode Launch Preflight Checklist (${items.length} Checks)`,
        "",
        "| ID | Category | Default Severity | Check | Remediation |",
        "| :--- | :--- | :--- | :--- | :--- |"
      ];
      for (const item of items) {
        lines.push(
          `| \`${item.id}\` | ${escapeMdCell(CATEGORIES[item.category].label)} | ${item.defaultSeverity} | ${escapeMdCell(item.title)} | ${escapeMdCell(item.remediation)} |`
        );
      }
      return lines.join("\n");
    }

    const lines = [`Vibecode Launch Preflight Checklist (${items.length} checks)`, ""];
    let currentCat = "";
    for (const item of items) {
      if (item.category !== currentCat) {
        currentCat = item.category;
        lines.push(`[${CATEGORIES[currentCat].label}] (${currentCat})`);
      }
      lines.push(`  - ${item.id} (${item.defaultSeverity}): ${item.title}`);
    }
    return lines.join("\n");
  }

  /**
   * Render a domain error into stdout (JSON) or stderr-ready human text.
   * @param {import("./errors.mjs").PreflightError} err Domain error.
   * @param {"text"|"json"|"markdown"} format Output format.
   * @returns {string}
   */
  renderError(err, format) {
    if (format === "json") {
      return JSON.stringify(err.toJSON(), null, 2);
    }
    const lines = [`Error [${err.code}]: ${err.message}`];
    if (err.boundaryReason) {
      lines.push(`Boundary: ${err.boundaryReason}`);
    }
    if (err.nextStep) {
      lines.push(
        `Optional cloud escalation: ${err.nextStep.apify_actor} via ${err.nextStep.mcp_endpoint} (see ${err.nextStep.docs})`
      );
    }
    return lines.join("\n");
  }

  /**
   * Render GitHub PR-ready Markdown report with Score (X/30), severity counts,
   * category summary, and file:line findings table.
   * @param {Record<string, any>} result Audit result.
   * @returns {string}
   */
  #renderAuditMarkdown(result) {
    const s = result.summary;
    const statusLabel = result.ok ? "PASS" : "FAIL";
    const lines = [
      `## Vibecode Launch Preflight — Score (${s.score}/${s.max_score})`,
      "",
      `- **Status:** ${statusLabel} (exit code \`${result.exit_code}\`, fail policy \`${result.fail_on}\`)`,
      `- **Checks Passed:** ${s.checks_passed}/${s.checks_total}`,
      `- **Findings:** ${s.findings_count} total (${s.errors_count} errors, ${s.warnings_count} warnings)`,
      `- **Files Scanned:** ${s.files_scanned}`,
      "",
      "### Category Breakdown",
      "",
      "| Category | Passed | Failed | Errors | Warnings |",
      "| :--- | ---: | ---: | ---: | ---: |"
    ];

    for (const [catId, catStats] of Object.entries(s.categories)) {
      const label = CATEGORIES[catId]?.label ?? catId;
      lines.push(
        `| ${escapeMdCell(label)} (\`${catId}\`) | ${catStats.checks_passed}/${catStats.checks_total} | ${catStats.checks_failed} | ${catStats.errors_count} | ${catStats.warnings_count} |`
      );
    }

    lines.push("");
    if (result.findings.length === 0) {
      lines.push("### Findings", "", "All launch preflight checks passed cleanly (`0` findings).");
    } else {
      lines.push(
        "### Findings",
        "",
        "| Rule | Severity | Location | Issue | Remediation Hint |",
        "| :--- | :--- | :--- | :--- | :--- |"
      );
      for (const f of result.findings) {
        const loc = `\`${f.file}:${f.line}\``;
        lines.push(
          `| \`${f.rule_id}\` | ${f.severity.toUpperCase()} | ${escapeMdCell(loc)} | ${escapeMdCell(f.message)} | ${escapeMdCell(f.remediation)} |`
        );
      }
    }

    lines.push(
      "",
      "> **Post-Deploy Live Checks (Optional):** Offline audit checks source, SQL, and static config at `$0`. For live headless browser font fallback, Core Web Vitals, or production sitemap/OWASP headers, see [`docs/CLOUD_APIFY.md`](docs/CLOUD_APIFY.md)."
    );

    return lines.join("\n");
  }

  /**
   * Render terminal-friendly plain text report.
   * @param {Record<string, any>} result Audit result.
   * @returns {string}
   */
  #renderAuditText(result) {
    const s = result.summary;
    const status = result.ok ? "PASS" : "FAIL";
    const lines = [
      `vibecode-launch-preflight v${result.version} — ${status}`,
      `Target: ${result.target}`,
      `Score: ${s.score}/${s.max_score} | Findings: ${s.findings_count} (${s.errors_count} errors, ${s.warnings_count} warnings) | Files scanned: ${s.files_scanned}`,
      ""
    ];

    if (result.findings.length === 0) {
      lines.push("All active launch preflight checks passed with 0 findings.");
      return lines.join("\n");
    }

    for (const f of result.findings) {
      const tag = f.severity === "error" ? "ERROR" : "WARN ";
      lines.push(`[${tag}] ${f.rule_id} ${f.file}:${f.line}:${f.column} — ${f.message}`);
      lines.push(`        Fix: ${f.remediation}`);
    }
    return lines.join("\n");
  }
}
