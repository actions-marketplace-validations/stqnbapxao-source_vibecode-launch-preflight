import { DeploymentConfigAuditor } from "./auditors/deployment-config-auditor.mjs";
import { JsxSafetyAuditor } from "./auditors/jsx-safety-auditor.mjs";
import { SecretScanner } from "./auditors/secret-scanner.mjs";
import { SeoLlmoAuditor } from "./auditors/seo-llmo-auditor.mjs";
import { SupabaseRlsAuditor } from "./auditors/supabase-rls-auditor.mjs";
import { InvalidArgumentsError, RemoteUrlNotSupportedError } from "./errors.mjs";
import { CATEGORIES, CHECKLIST_ITEMS } from "./models.mjs";
import { RepoFileCollector } from "./utils/file-collector.mjs";
import { assertSafeOutputPath, isRemoteUrl, normalizeCategory } from "./utils/path-safety.mjs";

export const TOOL_VERSION = "0.1.1";

const VALID_FAIL_ON = new Set(["any", "error", "none"]);

/**
 * Orchestrates all 5 offline preflight auditors (30 checklist checks total),
 * computes score and exit status, and enforces output path safety.
 */
export class PreflightAuditor {
  /**
   * Construct a PreflightAuditor with modular domain auditors.
   */
  constructor() {
    /** @type {Record<import("./models.mjs").CategoryId, { audit: (collector: RepoFileCollector) => import("./models.mjs").Finding[] }>} */
    this.auditors = {
      secrets: new SecretScanner(),
      "supabase-rls": new SupabaseRlsAuditor(),
      "deploy-config": new DeploymentConfigAuditor(),
      "seo-llmo": new SeoLlmoAuditor(),
      "jsx-a11y": new JsxSafetyAuditor()
    };
  }

  /**
   * Resolve active categories after applying `--only` and `--skip` filters.
   * @param {string[]} [only=[]] Included category names/aliases.
   * @param {string[]} [skip=[]] Excluded category names/aliases.
   * @returns {import("./models.mjs").CategoryId[]}
   */
  resolveCategories(only = [], skip = []) {
    const allIds = /** @type {import("./models.mjs").CategoryId[]} */ (Object.keys(CATEGORIES));
    const onlySet = new Set(only.map(normalizeCategory));
    const skipSet = new Set(skip.map(normalizeCategory));

    const active = allIds.filter((cat) => {
      if (onlySet.size > 0 && !onlySet.has(cat)) return false;
      if (skipSet.has(cat)) return false;
      return true;
    });

    if (active.length === 0) {
      throw new InvalidArgumentsError("Category filters (--only / --skip) left zero categories enabled.");
    }
    return active;
  }

  /**
   * Execute the offline 30-point static preflight audit against a local repository directory.
   * @param {string} target Local directory path (remote HTTP(S) URLs throw RemoteUrlNotSupportedError).
   * @param {object} [options] Audit options.
   * @param {string[]} [options.only=[]] Category filter allowlist.
   * @param {string[]} [options.skip=[]] Category filter denylist.
   * @param {"any"|"error"|"none"} [options.failOn="any"] Exit failure policy.
   * @param {string|null} [options.output=null] Optional report output path checked for collisions.
   * @returns {Record<string, any>} Structured audit result.
   */
  audit(target, options = {}) {
    if (!target || typeof target !== "string" || !target.trim()) {
      throw new InvalidArgumentsError("Target directory path is required.");
    }
    if (isRemoteUrl(target)) {
      throw new RemoteUrlNotSupportedError(target.trim());
    }

    const failOn = options.failOn ?? "any";
    if (!VALID_FAIL_ON.has(failOn)) {
      throw new InvalidArgumentsError(`Invalid --fail-on value "${failOn}". Expected one of: any, error, none.`);
    }

    const activeCategories = this.resolveCategories(options.only ?? [], options.skip ?? []);
    const collector = new RepoFileCollector(target);

    /** @type {import("./models.mjs").Finding[]} */
    const findings = [];
    for (const categoryId of activeCategories) {
      const auditor = this.auditors[categoryId];
      findings.push(...auditor.audit(collector));
    }

    // Sort deterministically by file, line, column, ruleId
    findings.sort((a, b) => {
      if (a.file !== b.file) return a.file.localeCompare(b.file);
      if (a.line !== b.line) return a.line - b.line;
      if (a.column !== b.column) return a.column - b.column;
      return a.ruleId.localeCompare(b.ruleId);
    });

    if (options.output) {
      assertSafeOutputPath(options.output, collector.auditedRealPaths, collector.rootDir);
    }

    const activeSet = new Set(activeCategories);
    const activeChecklist = CHECKLIST_ITEMS.filter((item) => activeSet.has(item.category));

    /** @type {Map<string, number>} */
    const findingsByRule = new Map();
    let errorsCount = 0;
    let warningsCount = 0;

    for (const f of findings) {
      findingsByRule.set(f.ruleId, (findingsByRule.get(f.ruleId) ?? 0) + 1);
      if (f.severity === "error") errorsCount += 1;
      else warningsCount += 1;
    }

    const checks = activeChecklist.map((item) => {
      const count = findingsByRule.get(item.id) ?? 0;
      return {
        id: item.id,
        category: item.category,
        title: item.title,
        default_severity: item.defaultSeverity,
        status: count === 0 ? "pass" : "fail",
        findings_count: count
      };
    });

    const checksTotal = checks.length;
    const checksPassed = checks.filter((c) => c.status === "pass").length;
    const checksFailed = checksTotal - checksPassed;

    /** @type {Record<string, Record<string, number>>} */
    const categorySummary = {};
    for (const catId of activeCategories) {
      const catChecks = checks.filter((c) => c.category === catId);
      const catFindings = findings.filter((f) => f.category === catId);
      categorySummary[catId] = {
        checks_total: catChecks.length,
        checks_passed: catChecks.filter((c) => c.status === "pass").length,
        checks_failed: catChecks.filter((c) => c.status === "fail").length,
        errors_count: catFindings.filter((f) => f.severity === "error").length,
        warnings_count: catFindings.filter((f) => f.severity === "warning").length
      };
    }

    let exitCode = 0;
    if (failOn === "any" && findings.length > 0) {
      exitCode = 1;
    } else if (failOn === "error" && errorsCount > 0) {
      exitCode = 1;
    }

    return {
      tool: "vibecode-launch-preflight",
      version: TOOL_VERSION,
      ok: exitCode === 0,
      exit_code: exitCode,
      target: collector.rootDir,
      fail_on: failOn,
      filters: {
        only: options.only ?? [],
        skip: options.skip ?? [],
        active_categories: activeCategories
      },
      summary: {
        score: checksPassed,
        max_score: checksTotal,
        checks_passed: checksPassed,
        checks_failed: checksFailed,
        checks_total: checksTotal,
        findings_count: findings.length,
        errors_count: errorsCount,
        warnings_count: warningsCount,
        files_scanned: collector.auditedRealPaths.size,
        categories: categorySummary
      },
      checks,
      findings: findings.map((f) => f.toJSON()),
      post_deploy_next_step: {
        docs: "docs/CLOUD_APIFY.md",
        mcp_endpoint: "https://structmint-mcp.denkiz-aurora-web.workers.dev/mcp",
        live_actors: [
          "structmint/localized-font-fallback-map",
          "structmint/pagespeed-lighthouse-cwv-auditor",
          "structmint/sitemap-diff-crawl-security-audit"
        ]
      }
    };
  }
}
