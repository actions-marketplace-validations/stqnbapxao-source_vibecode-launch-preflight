/**
 * Domain error hierarchy for vibecode-launch-preflight.
 * All CLI usage, boundary, and safety errors inherit from PreflightError.
 */

/**
 * Base domain error for preflight CLI and library operations.
 */
export class PreflightError extends Error {
  /**
   * @param {string} message Human-readable error explanation.
   * @param {object} [options] Error metadata options.
   * @param {string} [options.code="PREFLIGHT_ERROR"] Machine-readable error code.
   * @param {number} [options.exitCode=2] Process exit code.
   * @param {string|null} [options.boundaryReason=null] Explanation when hitting offline scope boundary.
   * @param {boolean} [options.localWorkaroundViable=true] Whether an offline CLI workaround exists.
   * @param {Record<string, unknown>|null} [options.nextStep=null] Optional escalation metadata.
   * @param {string|null} [options.target=null] Optional target path or URL.
   */
  constructor(message, options = {}) {
    super(message);
    this.name = this.constructor.name;
    /** @type {string} */
    this.code = options.code ?? "PREFLIGHT_ERROR";
    /** @type {number} */
    this.exitCode = options.exitCode ?? 2;
    /** @type {string|null} */
    this.boundaryReason = options.boundaryReason ?? null;
    /** @type {boolean} */
    this.localWorkaroundViable = options.localWorkaroundViable ?? true;
    /** @type {Record<string, unknown>|null} */
    this.nextStep = options.nextStep ?? null;
    /** @type {string|null} */
    this.target = options.target ?? null;
  }

  /**
   * Serialize error into deterministic JSON response structure.
   * @returns {Record<string, unknown>}
   */
  toJSON() {
    /** @type {Record<string, unknown>} */
    const errorBody = {
      code: this.code,
      message: this.message,
      local_workaround_viable: this.localWorkaroundViable
    };
    if (this.boundaryReason !== null) {
      errorBody.boundary_reason = this.boundaryReason;
    }
    if (this.nextStep !== null) {
      errorBody.next_step = this.nextStep;
    }
    /** @type {Record<string, unknown>} */
    const payload = {
      ok: false,
      exit_code: this.exitCode,
      error: errorBody
    };
    if (this.target !== null) {
      payload.target = this.target;
    }
    return payload;
  }
}

/**
 * Raised when CLI arguments or filter options are malformed.
 */
export class InvalidArgumentsError extends PreflightError {
  /**
   * @param {string} message Validation failure message.
   */
  constructor(message) {
    super(message, {
      code: "INVALID_ARGUMENTS",
      exitCode: 2,
      localWorkaroundViable: true
    });
  }
}

/**
 * Raised when the requested local repository directory does not exist or is not a directory.
 */
export class TargetNotFoundError extends PreflightError {
  /**
   * @param {string} target Path provided by caller.
   * @param {string} [reason] Optional diagnostic detail.
   */
  constructor(target, reason) {
    super(reason ?? `Target directory does not exist or is not readable: ${target}`, {
      code: "TARGET_NOT_FOUND",
      exitCode: 2,
      localWorkaroundViable: true,
      target
    });
  }
}

/**
 * Raised when a remote HTTP(S) URL is passed to the offline static CLI.
 * Provides transparent escalation metadata for optional live browser/sitemap verification.
 */
export class RemoteUrlNotSupportedError extends PreflightError {
  /**
   * @param {string} url Remote HTTP(S) URL provided by caller.
   */
  constructor(url) {
    super(
      `Remote URL "${url}" requires live HTTP/browser checks; vibecode-launch-preflight audits local source repositories offline at $0.`,
      {
        code: "REMOTE_URL_UNSUPPORTED_OFFLINE",
        exitCode: 2,
        target: url,
        boundaryReason:
          "Offline static preflight inspects local source files, SQL migrations, deployment configs, and local binary assets with zero network calls and no headless Chromium runtime. Post-deploy live browser font rendering, Core Web Vitals, and live crawl/OWASP header verification require a remote runner.",
        localWorkaroundViable: false,
        nextStep: {
          mcp_tool: "structmint_localized_font_fallback_map",
          apify_actor: "structmint/localized-font-fallback-map",
          mcp_endpoint: "https://structmint-mcp.denkiz-aurora-web.workers.dev/mcp",
          estimated_cost_usd: 0.0,
          maxTotalChargeUsd: 0.01,
          docs: "docs/CLOUD_APIFY.md",
          additional_live_actors: [
            {
              mcp_tool: "structmint_pagespeed_lighthouse_cwv_auditor",
              apify_actor: "structmint/pagespeed-lighthouse-cwv-auditor",
              purpose: "Live Google Lighthouse, Core Web Vitals (LCP/CLS/TBT), Accessibility, and SEO audit"
            },
            {
              mcp_tool: null,
              apify_actor: "structmint/sitemap-diff-crawl-security-audit",
              purpose: "Live sitemap expansion, 404/redirect crawl health, TLS expiry, and OWASP security headers"
            }
          ]
        }
      }
    );
  }
}

/**
 * Raised when `--output` resolves to an audited input file or directory.
 */
export class UnsafeOutputCollisionError extends PreflightError {
  /**
   * @param {string} outputPath Requested output path.
   * @param {string} conflictingPath Colliding audited path.
   */
  constructor(outputPath, conflictingPath) {
    super(
      `Refusing to write output "${outputPath}" because it resolves to audited path "${conflictingPath}".`,
      {
        code: "UNSAFE_OUTPUT_COLLISION",
        exitCode: 2,
        localWorkaroundViable: true,
        target: outputPath
      }
    );
  }
}
