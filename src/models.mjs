/**
 * Domain models and the canonical 30-point launch preflight checklist.
 */

/**
 * @typedef {"error" | "warning"} Severity
 * @typedef {"secrets" | "supabase-rls" | "deploy-config" | "seo-llmo" | "jsx-a11y"} CategoryId
 */

/**
 * Canonical audit category definitions.
 * @type {Readonly<Record<CategoryId, { id: CategoryId, label: string, description: string }>>}
 */
export const CATEGORIES = Object.freeze({
  secrets: {
    id: "secrets",
    label: "Secrets & Keys",
    description: "Client-side secret exposure, service_role JWTs, test keys, and committed .env secrets"
  },
  "supabase-rls": {
    id: "supabase-rls",
    label: "Supabase RLS & SQL",
    description: "Row Level Security enablement, policies, SECURITY DEFINER search_path, and indexes"
  },
  "deploy-config": {
    id: "deploy-config",
    label: "Deploy & Routing Config",
    description: "SPA fallback rewrites, CORS safety, OWASP headers, source maps, and build checks"
  },
  "seo-llmo": {
    id: "seo-llmo",
    label: "SEO & AI Discovery (LLMO)",
    description: "robots.txt, sitemap.xml, llms.txt, AI crawler directives, OpenGraph, and og:image binary"
  },
  "jsx-a11y": {
    id: "jsx-a11y",
    label: "Hydration & Accessibility",
    description: "SSR browser globals, nondeterministic render calls, img alt/dimensions, and interactive a11y"
  }
});

/**
 * @typedef {Object} ChecklistItem
 * @property {string} id Rule identifier (e.g., "SEC-01").
 * @property {CategoryId} category Category identifier.
 * @property {string} title Concise check title.
 * @property {Severity} defaultSeverity Severity when violated.
 * @property {string} description What the check inspects and prevents.
 * @property {string} remediation Recommended fix summary.
 */

/**
 * Exact 30-point offline launch preflight checklist (6 checks x 5 categories).
 * @type {readonly ChecklistItem[]}
 */
export const CHECKLIST_ITEMS = Object.freeze([
  // 1. Secrets & Keys (6)
  {
    id: "SEC-01",
    category: "secrets",
    title: "No Supabase service_role JWT or secret key exposure",
    defaultSeverity: "error",
    description: "Detects decoded JWTs with role=service_role, sb_secret_ keys, or hardcoded SUPABASE_SERVICE_ROLE_KEY literals.",
    remediation: "Keep service_role keys strictly in server-only runtime environment variables and rotate leaked keys."
  },
  {
    id: "SEC-02",
    category: "secrets",
    title: "No hardcoded production payment, cloud, AI, or private keys",
    defaultSeverity: "error",
    description: "Detects sk_live_, sk_test_, rk_live_, rk_test_, AKIA AWS keys, GitHub PATs, Anthropic/OpenAI keys, and PEM private keys.",
    remediation: "Remove secret literals from source control, move to secret manager/env vars, and revoke exposed credentials."
  },
  {
    id: "SEC-03",
    category: "secrets",
    title: "No hardcoded test publishable keys (pk_test_) in launch code",
    defaultSeverity: "error",
    description: "Flags hardcoded Stripe pk_test_ publishable keys shipped instead of environment-configured live keys.",
    remediation: "Read publishable keys from NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY / VITE_STRIPE_PUBLISHABLE_KEY."
  },
  {
    id: "SEC-04",
    category: "secrets",
    title: "No private secrets exposed via NEXT_PUBLIC_ / VITE_ or client components",
    defaultSeverity: "error",
    description: "Flags secret-suffixed public env prefixes and server env vars read inside 'use client' or browser components.",
    remediation: "Rename without public prefixes and move secret access to Route Handlers, Server Actions, or edge functions."
  },
  {
    id: "SEC-05",
    category: "secrets",
    title: "No real secret values inside local .env / .env.local / .env.production files",
    defaultSeverity: "error",
    description: "Flags committed or present non-template .env files containing real tokens, JWTs, or database passwords.",
    remediation: "Keep only empty placeholders in .env.example, gitignore .env*, and inject secrets via hosting platform env."
  },
  {
    id: "SEC-06",
    category: "secrets",
    title: "No hardcoded Supabase URL or anon JWT literals in source files",
    defaultSeverity: "warning",
    description: "Flags hardcoded https://<ref>.supabase.co URLs and anon JWT literals instead of environment configuration.",
    remediation: "Load Supabase URL and anon key from NEXT_PUBLIC_SUPABASE_URL / NEXT_PUBLIC_SUPABASE_ANON_KEY."
  },

  // 2. Supabase RLS & SQL (6)
  {
    id: "RLS-01",
    category: "supabase-rls",
    title: "Every public table enables Row Level Security",
    defaultSeverity: "error",
    description: "Checks that every CREATE TABLE in public schema has a matching ALTER TABLE ... ENABLE ROW LEVEL SECURITY.",
    remediation: "Add ALTER TABLE public.<table> ENABLE ROW LEVEL SECURITY; in migrations."
  },
  {
    id: "RLS-02",
    category: "supabase-rls",
    title: "Every RLS-enabled table defines at least one explicit policy",
    defaultSeverity: "error",
    description: "Flags tables with RLS enabled and zero CREATE POLICY statements (silent total lockout or drift risk).",
    remediation: "Add explicit least-privilege CREATE POLICY rules for intended roles."
  },
  {
    id: "RLS-03",
    category: "supabase-rls",
    title: "No overly permissive USING (true) / WITH CHECK (true) policies",
    defaultSeverity: "error",
    description: "Flags USING (true) or WITH CHECK (true) on anon, authenticated, or PUBLIC roles.",
    remediation: "Restrict policies with ownership checks such as (SELECT auth.uid()) = user_id."
  },
  {
    id: "RLS-04",
    category: "supabase-rls",
    title: "SECURITY DEFINER functions pin explicit search_path",
    defaultSeverity: "error",
    description: "Flags SECURITY DEFINER SQL functions missing SET search_path = '' or SET search_path = public, pg_temp.",
    remediation: "Add SET search_path = '' to every SECURITY DEFINER function and schema-qualify object names."
  },
  {
    id: "RLS-05",
    category: "supabase-rls",
    title: "Columns compared with auth.uid() in RLS policies are indexed",
    defaultSeverity: "warning",
    description: "Checks that user/tenant columns used in auth.uid() policy predicates have a CREATE INDEX or PRIMARY KEY.",
    remediation: "Create a B-tree index on the RLS predicate column (e.g., CREATE INDEX idx_table_user_id ON public.table (user_id))."
  },
  {
    id: "RLS-06",
    category: "supabase-rls",
    title: "Policies cache auth.uid()/auth.jwt() via SELECT and avoid GRANT ALL to anon",
    defaultSeverity: "warning",
    description: "Detects uncached bare auth.uid() per-row calls and overbroad GRANT ALL privileges to anon/PUBLIC.",
    remediation: "Wrap auth.uid() as (SELECT auth.uid()) in policies and revoke unnecessary GRANT ALL from anon/PUBLIC."
  },

  // 3. Deploy & Routing Config (6)
  {
    id: "CFG-01",
    category: "deploy-config",
    title: "Vite/React SPAs declare deep-link fallback rewrites",
    defaultSeverity: "error",
    description: "Verifies SPA fallback rewrites to /index.html in vercel.json, netlify.toml, or public/_redirects so refresh does not 404.",
    remediation: "Add SPA rewrite fallback (e.g. vercel.json rewrites [{ source: '/(.*)', destination: '/index.html' }])."
  },
  {
    id: "CFG-02",
    category: "deploy-config",
    title: "No wildcard CORS (*) with credentials or on sensitive API routes",
    defaultSeverity: "error",
    description: "Flags Access-Control-Allow-Origin: * paired with Allow-Credentials: true or applied to /api/auth, /api/admin, /api/billing.",
    remediation: "Restrict Access-Control-Allow-Origin to explicit trusted production origins."
  },
  {
    id: "CFG-03",
    category: "deploy-config",
    title: "Baseline clickjacking, MIME-sniffing, and referrer headers configured",
    defaultSeverity: "warning",
    description: "Checks deployment headers for X-Frame-Options (or CSP frame-ancestors), X-Content-Type-Options, and Referrer-Policy.",
    remediation: "Configure X-Frame-Options: DENY, X-Content-Type-Options: nosniff, and Referrer-Policy: strict-origin-when-cross-origin."
  },
  {
    id: "CFG-04",
    category: "deploy-config",
    title: "Strict-Transport-Security (HSTS) and Content-Security-Policy declared",
    defaultSeverity: "warning",
    description: "Checks deployment headers for HSTS and Content-Security-Policy hardening.",
    remediation: "Add Strict-Transport-Security and Content-Security-Policy headers in next.config.*, vercel.json, netlify.toml, or _headers."
  },
  {
    id: "CFG-05",
    category: "deploy-config",
    title: "No exposed client source maps (.js.map) in production builds or public/",
    defaultSeverity: "error",
    description: "Flags productionBrowserSourceMaps: true, Vite sourcemap: true, and public/*.map source map files.",
    remediation: "Set productionBrowserSourceMaps: false / Vite sourcemap: 'hidden' and remove .map files from public/."
  },
  {
    id: "CFG-06",
    category: "deploy-config",
    title: "TypeScript and ESLint build gates are not bypassed in next.config.*",
    defaultSeverity: "warning",
    description: "Flags ignoreBuildErrors: true and ignoreDuringBuilds: true in Next.js config.",
    remediation: "Fix type/lint errors and remove ignoreBuildErrors/ignoreDuringBuilds overrides before shipping."
  },

  // 4. Launch SEO & AI Discovery / LLMO (6)
  {
    id: "SEO-01",
    category: "seo-llmo",
    title: "robots.txt exists and does not block all crawlers (Disallow: /)",
    defaultSeverity: "error",
    description: "Checks for public/robots.txt or app/robots.* and ensures User-agent: * does not set Disallow: /.",
    remediation: "Add public/robots.txt (or app/robots.ts) allowing public pages while disallowing private API/admin paths."
  },
  {
    id: "SEO-02",
    category: "seo-llmo",
    title: "Valid sitemap.xml or app/sitemap.* present without localhost URLs",
    defaultSeverity: "warning",
    description: "Checks for public/sitemap.xml or app/sitemap.* and rejects localhost/127.0.0.1 placeholder URLs.",
    remediation: "Generate a production sitemap.xml (or app/sitemap.ts) with canonical HTTPS URLs and reference it in robots.txt."
  },
  {
    id: "SEO-03",
    category: "seo-llmo",
    title: "public/llms.txt exists with valid Markdown heading and links",
    defaultSeverity: "warning",
    description: "Checks for public/llms.txt following llmstxt.org conventions (# Title and key markdown links).",
    remediation: "Add public/llms.txt summarizing product purpose, docs, pricing, and canonical URLs for LLM discovery."
  },
  {
    id: "SEO-04",
    category: "seo-llmo",
    title: "robots.txt explicitly declares policy for AI search crawlers",
    defaultSeverity: "warning",
    description: "Checks GPTBot, OAI-SearchBot, Claude-SearchBot, and PerplexityBot rules in robots.txt.",
    remediation: "Add explicit Allow: / (or deliberate policy) directives for GPTBot, OAI-SearchBot, Claude-SearchBot, and PerplexityBot."
  },
  {
    id: "SEO-05",
    category: "seo-llmo",
    title: "OpenGraph metadata defined without starter template placeholders",
    defaultSeverity: "error",
    description: "Verifies og:title, og:description, and og:image in index.html or Next.js metadata without 'Create Next App'/'Vite + React' placeholders.",
    remediation: "Configure real product og:title, og:description, and og:image in app/layout.* metadata or index.html."
  },
  {
    id: "SEO-06",
    category: "seo-llmo",
    title: "Local og:image asset exists and passes binary PNG/JPEG/WebP dimensions check",
    defaultSeverity: "error",
    description: "Verifies local og:image exists on disk, has valid PNG/JPEG/WebP binary headers, and meets >= 600x315 minimum dimensions.",
    remediation: "Provide a valid 1200x630 PNG/JPEG/WebP asset at public/og-image.png or app/opengraph-image.png."
  },

  // 5. Static JSX/TSX/HTML Hydration & A11y Traps (6)
  {
    id: "JSX-01",
    category: "jsx-a11y",
    title: "No unguarded browser globals (window/localStorage/document) in SSR render path",
    defaultSeverity: "error",
    description: "Flags window., localStorage., sessionStorage., and document. accessed directly during render outside useEffect or typeof guards.",
    remediation: "Move browser-only reads into useEffect/event handlers or guard with typeof window !== 'undefined'."
  },
  {
    id: "JSX-02",
    category: "jsx-a11y",
    title: "No nondeterministic Date.now() or Math.random() in SSR render path",
    defaultSeverity: "error",
    description: "Flags Date.now() and Math.random() evaluated during render, which causes server/client React hydration mismatches.",
    remediation: "Compute random/time values inside useEffect, server props, or stable React useId() hooks."
  },
  {
    id: "JSX-03",
    category: "jsx-a11y",
    title: "Every <img> element specifies an alt attribute",
    defaultSeverity: "warning",
    description: "Checks all <img> tags across JSX/TSX/HTML for an explicit alt attribute (use alt=\"\" for decorative images).",
    remediation: "Add descriptive alt text (or alt=\"\" for purely decorative graphics) to every <img> tag."
  },
  {
    id: "JSX-04",
    category: "jsx-a11y",
    title: "Every <img> element specifies explicit width and height attributes",
    defaultSeverity: "warning",
    description: "Checks <img> tags for explicit width and height attributes to prevent Cumulative Layout Shift (CLS).",
    remediation: "Set intrinsic width and height attributes on <img> (or use next/image with dimensions)."
  },
  {
    id: "JSX-05",
    category: "jsx-a11y",
    title: "Clickable <div onClick> / <span onClick> elements provide keyboard semantics",
    defaultSeverity: "warning",
    description: "Flags <div onClick> and <span onClick> elements missing role, tabIndex, or key handler (onKeyDown/onKeyUp).",
    remediation: "Prefer native <button type=\"button\">, or add role=\"button\", tabIndex={0}, and onKeyDown."
  },
  {
    id: "JSX-06",
    category: "jsx-a11y",
    title: "Icon-only <button> elements include an accessible label",
    defaultSeverity: "warning",
    description: "Flags <button> elements containing only SVG/icon children and lacking aria-label, aria-labelledby, title, or sr-only text.",
    remediation: "Add aria-label=\"...\" (or visible/sr-only text) to every icon-only <button>."
  }
]);

/**
 * Lookup map of checklist rule ID -> ChecklistItem.
 * @type {ReadonlyMap<string, ChecklistItem>}
 */
export const CHECKLIST_BY_ID = new Map(CHECKLIST_ITEMS.map((item) => [item.id, item]));

/**
 * Represents one actionable preflight finding at a specific file and line.
 */
export class Finding {
  /**
   * @param {object} params Finding properties.
   * @param {string} params.ruleId Rule ID (e.g. "SEC-01").
   * @param {CategoryId} params.category Category identifier.
   * @param {Severity} params.severity Finding severity ("error" | "warning").
   * @param {string} params.file Repository-relative path using forward slashes.
   * @param {number} [params.line=1] 1-based line number.
   * @param {number} [params.column=1] 1-based column number.
   * @param {string} params.message Clear explanation of the detected issue.
   * @param {string} [params.remediation] Concrete remediation guidance.
   */
  constructor({ ruleId, category, severity, file, line = 1, column = 1, message, remediation }) {
    const rule = CHECKLIST_BY_ID.get(ruleId);
    /** @type {string} */
    this.ruleId = ruleId;
    /** @type {CategoryId} */
    this.category = category;
    /** @type {Severity} */
    this.severity = severity;
    /** @type {string} */
    this.file = file;
    /** @type {number} */
    this.line = line;
    /** @type {number} */
    this.column = column;
    /** @type {string} */
    this.message = message;
    /** @type {string} */
    this.remediation = remediation ?? rule?.remediation ?? "Review and remediate finding.";
  }

  /**
   * Serialize finding into plain JSON-friendly snake_case object.
   * @returns {Record<string, unknown>}
   */
  toJSON() {
    return {
      rule_id: this.ruleId,
      category: this.category,
      severity: this.severity,
      file: this.file,
      line: this.line,
      column: this.column,
      message: this.message,
      remediation: this.remediation
    };
  }
}
