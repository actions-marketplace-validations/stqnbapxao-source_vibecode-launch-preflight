import path from "node:path";
import { Finding } from "../models.mjs";

const SENSITIVE_ROUTE_RE = /\/api\/(?:auth|admin|billing|stripe|webhook)|\/api\/\(/i;

/**
 * Extract header names configured inside Vercel, Netlify, Next.js, or _headers files.
 * @param {string} relPath Config file path.
 * @param {string} text File contents.
 * @returns {Set<string>} Lowercased HTTP header names found.
 */
function extractConfiguredHeaderNames(relPath, text) {
  const found = new Set();
  const base = path.posix.basename(relPath);
  const candidates = [
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "strict-transport-security",
    "content-security-policy"
  ];
  const lower = text.toLowerCase();
  for (const header of candidates) {
    if (lower.includes(header)) {
      found.add(header);
    }
  }
  if (lower.includes("frame-ancestors")) {
    found.add("x-frame-options");
  }
  if (base === "middleware.ts" || base === "middleware.js" || base === "middleware.mjs") {
    // Only treat middleware headers as configured if response headers are actually set
    if (!lower.includes("headers.set")) {
      found.clear();
    }
  }
  return found;
}

/**
 * Audits Next.js, Vercel, Netlify, and Vite deployment configs for SPA routing rewrites,
 * CORS wildcards, security headers, source maps, and build-gate bypasses.
 */
export class DeploymentConfigAuditor {
  /**
   * Run all 6 deployment and routing configuration checks (CFG-01..CFG-06).
   * @param {import("../utils/file-collector.mjs").RepoFileCollector} collector Repository collector.
   * @returns {Finding[]}
   */
  audit(collector) {
    /** @type {Finding[]} */
    const findings = [];

    const pkg = collector.readPackageJson();
    const deps = { ...(pkg?.dependencies ?? {}), ...(pkg?.devDependencies ?? {}) };

    const nextConfigRel = ["next.config.mjs", "next.config.js", "next.config.ts", "next.config.cjs"].find((f) =>
      collector.hasFile(f)
    );
    const viteConfigRel = ["vite.config.ts", "vite.config.js", "vite.config.mjs"].find((f) => collector.hasFile(f));

    const isNext = Boolean(deps.next || nextConfigRel);
    const isServerFramework = Boolean(
      deps.astro || deps["@remix-run/node"] || deps["@sveltejs/kit"] || deps.nuxt || deps.express || deps.fastify
    );
    const isSpa = !isNext && !isServerFramework && Boolean(deps.vite || deps["react-scripts"] || deps["react-router-dom"] || viteConfigRel);

    const vercelText = collector.hasFile("vercel.json") ? collector.readText("vercel.json") : null;
    const netlifyText = collector.hasFile("netlify.toml") ? collector.readText("netlify.toml") : null;
    const redirectsRel = ["public/_redirects", "_redirects"].find((f) => collector.hasFile(f));
    const redirectsText = redirectsRel ? collector.readText(redirectsRel) : null;
    const headersRel = ["public/_headers", "_headers"].find((f) => collector.hasFile(f));
    const headersText = headersRel ? collector.readText(headersRel) : null;
    const nextText = nextConfigRel ? collector.readText(nextConfigRel) : null;
    const viteText = viteConfigRel ? collector.readText(viteConfigRel) : null;
    const middlewareRel = ["middleware.ts", "middleware.js", "src/middleware.ts", "src/middleware.js"].find((f) =>
      collector.hasFile(f)
    );
    const middlewareText = middlewareRel ? collector.readText(middlewareRel) : null;

    // CFG-01: SPA fallback rewrite check
    if (isSpa) {
      const hasVercelFallback = this.#hasVercelSpaRewrite(vercelText);
      const hasNetlifyFallback = Boolean(netlifyText && /\[\[redirects\]\][\s\S]*?to\s*=\s*["']\/index\.html["'][\s\S]*?status\s*=\s*200/i.test(netlifyText));
      const hasRedirectsFile = Boolean(redirectsText && /^\s*\/\*\s+\/index\.html\s+200\b/m.test(redirectsText));

      if (!hasVercelFallback && !hasNetlifyFallback && !hasRedirectsFile) {
        const anchorFile = collector.hasFile("vercel.json")
          ? "vercel.json"
          : collector.hasFile("netlify.toml")
            ? "netlify.toml"
            : viteConfigRel ?? (collector.hasFile("package.json") ? "package.json" : ".");
        findings.push(
          new Finding({
            ruleId: "CFG-01",
            category: "deploy-config",
            severity: "error",
            file: anchorFile,
            line: 1,
            column: 1,
            message: "Vite/React SPA is missing deep-link fallback rewrite to /index.html (refreshing nested routes will 404)."
          })
        );
      }
    }

    // CFG-02: Wildcard CORS check across configs and API handlers
    this.#auditCorsConfigs(collector, vercelText, netlifyText, headersRel, headersText, nextConfigRel, nextText, findings);

    // CFG-03 & CFG-04: Security headers check
    const configuredHeaders = new Set();
    const headerSources = [
      ["vercel.json", vercelText],
      ["netlify.toml", netlifyText],
      [headersRel, headersText],
      [nextConfigRel, nextText],
      [middlewareRel, middlewareText]
    ];
    for (const [rel, txt] of headerSources) {
      if (rel && txt) {
        for (const h of extractConfiguredHeaderNames(rel, txt)) {
          configuredHeaders.add(h);
        }
      }
    }

    const headerAnchor =
      nextConfigRel ??
      (collector.hasFile("vercel.json") ? "vercel.json" : null) ??
      (collector.hasFile("netlify.toml") ? "netlify.toml" : null) ??
      headersRel ??
      viteConfigRel ??
      (collector.hasFile("package.json") ? "package.json" : "public/_headers");

    const missingBaseline = ["x-frame-options", "x-content-type-options", "referrer-policy"].filter(
      (h) => !configuredHeaders.has(h)
    );
    if (missingBaseline.length > 0) {
      findings.push(
        new Finding({
          ruleId: "CFG-03",
          category: "deploy-config",
          severity: "warning",
          file: headerAnchor,
          line: 1,
          column: 1,
          message: `Missing baseline security headers in deployment config: ${missingBaseline.join(", ")}.`
        })
      );
    }

    const missingHardening = ["strict-transport-security", "content-security-policy"].filter(
      (h) => !configuredHeaders.has(h)
    );
    if (missingHardening.length > 0) {
      findings.push(
        new Finding({
          ruleId: "CFG-04",
          category: "deploy-config",
          severity: "warning",
          file: headerAnchor,
          line: 1,
          column: 1,
          message: `Missing transport/content hardening headers: ${missingHardening.join(", ")}.`
        })
      );
    }

    // CFG-05: Exposed production source maps
    if (nextConfigRel && nextText) {
      const m = /\bproductionBrowserSourceMaps\s*:\s*true\b/.exec(nextText);
      if (m) {
        const loc = collector.locate(nextConfigRel, m.index);
        findings.push(
          new Finding({
            ruleId: "CFG-05",
            category: "deploy-config",
            severity: "error",
            file: nextConfigRel,
            line: loc.line,
            column: loc.column,
            message: "productionBrowserSourceMaps: true exposes client source code in production."
          })
        );
      }
    }

    if (viteConfigRel && viteText) {
      const m = /\bsourcemap\s*:\s*(true|["']inline["'])/.exec(viteText);
      if (m) {
        const loc = collector.locate(viteConfigRel, m.index);
        findings.push(
          new Finding({
            ruleId: "CFG-05",
            category: "deploy-config",
            severity: "error",
            file: viteConfigRel,
            line: loc.line,
            column: loc.column,
            message: `Vite sourcemap: ${m[1]} exposes client source maps; use false or "hidden".`
          })
        );
      }
    }

    const exposedMaps = collector.filterFiles(
      (relPath) => /\.(?:js|mjs|css)\.map$/i.test(relPath) && /^(?:public|static|dist|build|out)\//.test(relPath),
      { includeBuildOutput: true }
    );
    for (const mapRel of exposedMaps) {
      collector.markAudited(mapRel);
      findings.push(
        new Finding({
          ruleId: "CFG-05",
          category: "deploy-config",
          severity: "error",
          file: mapRel,
          line: 1,
          column: 1,
          message: `Exposed source map file "${mapRel}" found in publishable assets/output.`
        })
      );
    }

    // CFG-06: TypeScript / ESLint build gate bypasses in next.config.*
    if (nextConfigRel && nextText) {
      for (const m of nextText.matchAll(/\b(ignoreBuildErrors|ignoreDuringBuilds)\s*:\s*true\b/g)) {
        const loc = collector.locate(nextConfigRel, m.index ?? 0);
        findings.push(
          new Finding({
            ruleId: "CFG-06",
            category: "deploy-config",
            severity: "warning",
            file: nextConfigRel,
            line: loc.line,
            column: loc.column,
            message: `${m[1]}: true bypasses type/lint build safety gates in ${nextConfigRel}.`
          })
        );
      }
    }

    return findings;
  }

  /**
   * Verify whether vercel.json contains an SPA rewrite to /index.html.
   * @param {string|null} vercelText vercel.json raw text.
   * @returns {boolean}
   */
  #hasVercelSpaRewrite(vercelText) {
    if (!vercelText) return false;
    try {
      const parsed = JSON.parse(vercelText);
      const rewrites = Array.isArray(parsed.rewrites) ? parsed.rewrites : [];
      return rewrites.some(
        (rule) => typeof rule?.destination === "string" && /\/index\.html$/i.test(rule.destination.trim())
      );
    } catch {
      return /\/index\.html/.test(vercelText);
    }
  }

  /**
   * Inspect deployment configs and API handlers for unsafe wildcard CORS patterns (CFG-02).
   */
  #auditCorsConfigs(collector, vercelText, netlifyText, headersRel, headersText, nextConfigRel, nextText, findings) {
    if (vercelText) {
      try {
        const parsed = JSON.parse(vercelText);
        const headerBlocks = Array.isArray(parsed.headers) ? parsed.headers : [];
        for (const block of headerBlocks) {
          const src = String(block?.source ?? "");
          const list = Array.isArray(block?.headers) ? block.headers : [];
          const hasWildcardOrigin = list.some(
            (h) => String(h?.key).toLowerCase() === "access-control-allow-origin" && String(h?.value).trim() === "*"
          );
          const hasCredentials = list.some(
            (h) =>
              String(h?.key).toLowerCase() === "access-control-allow-credentials" &&
              String(h?.value).trim().toLowerCase() === "true"
          );
          if (hasWildcardOrigin && (hasCredentials || SENSITIVE_ROUTE_RE.test(src))) {
            findings.push(
              new Finding({
                ruleId: "CFG-02",
                category: "deploy-config",
                severity: "error",
                file: "vercel.json",
                line: 1,
                column: 1,
                message: `Unsafe wildcard CORS "*" on "${src || "/"}" ${hasCredentials ? "with Allow-Credentials: true" : "sensitive API route"}.`
              })
            );
          }
        }
      } catch {
        // Fallback text scan if vercel.json has syntax issue
      }
    }

    const textConfigs = [
      ["netlify.toml", netlifyText],
      [headersRel, headersText],
      [nextConfigRel, nextText]
    ];
    for (const [rel, txt] of textConfigs) {
      if (!rel || !txt) continue;
      const wildcardMatch = /Access-Control-Allow-Origin["'\s:=]+\*/i.exec(txt);
      if (!wildcardMatch) continue;
      const hasCredentials = /Access-Control-Allow-Credentials["'\s:=]+true/i.test(txt);
      const hasSensitiveRoute = SENSITIVE_ROUTE_RE.test(txt);
      if (hasCredentials || hasSensitiveRoute) {
        const loc = collector.locate(rel, wildcardMatch.index);
        findings.push(
          new Finding({
            ruleId: "CFG-02",
            category: "deploy-config",
            severity: "error",
            file: rel,
            line: loc.line,
            column: loc.column,
            message: `Wildcard CORS "*" detected alongside ${hasCredentials ? "Allow-Credentials: true" : "sensitive /api route"}.`
          })
        );
      }
    }

    const apiFiles = collector.filterFiles((relPath) =>
      /^(?:app|src\/app|pages|src\/pages)\/api\/.*\.(?:ts|tsx|js|jsx|mjs)$/.test(relPath) ||
      /^supabase\/functions\/.*\.(?:ts|js)$/.test(relPath)
    );
    for (const rel of apiFiles) {
      const txt = collector.readText(rel);
      if (!txt) continue;
      const wildcardMatch = /["']Access-Control-Allow-Origin["']\s*[,:]\s*["']\*["']/.exec(txt);
      if (!wildcardMatch) continue;
      const hasCredentials = /["']Access-Control-Allow-Credentials["']\s*[,:]\s*["']true["']/i.test(txt);
      const isSensitiveFile = /(?:auth|admin|billing|stripe|webhook)/i.test(rel);
      if (hasCredentials || isSensitiveFile) {
        const loc = collector.locate(rel, wildcardMatch.index);
        findings.push(
          new Finding({
            ruleId: "CFG-02",
            category: "deploy-config",
            severity: "error",
            file: rel,
            line: loc.line,
            column: loc.column,
            message: `Wildcard CORS "*" configured in ${hasCredentials ? "credentialed" : "sensitive"} API handler.`
          })
        );
      }
    }
  }
}
