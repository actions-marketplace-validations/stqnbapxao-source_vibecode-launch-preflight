# vibecode-launch-preflight

**Zero-dependency 30-point static launch preflight auditor for Next.js, Vite, React, Lovable, Bolt, and Supabase apps (`$0` offline CLI + GitHub Action).**

Built purely on Node.js `>= 20` built-ins with **zero third-party runtime dependencies**, **zero lifecycle scripts**, **zero network calls**, and **zero telemetry**. Catch leaked `service_role` keys, missing Supabase Row Level Security, broken SPA rewrites, missing `llms.txt` / OpenGraph / `og:image` assets, and SSR hydration or accessibility traps before pushing to production.

---

## Quick Start (`$0`, Offline)

Run directly with `npx --ignore-scripts` (no `node_modules` installed) or from a local checkout:

```bash
# Run against a local Next.js, Vite, Lovable, Bolt, or Supabase repository
npx --ignore-scripts github:stqnbapxao-source/vibecode-launch-preflight#v0.1.0 . --format markdown

# Inspect the built-in 30-point launch checklist
npx --ignore-scripts github:stqnbapxao-source/vibecode-launch-preflight#v0.1.0 --checklist --format markdown
```

Or try it against the included example repositories:

```bash
# Clean starter -> Score 30/30 (exit 0)
node ./bin/vibecode-launch-preflight.mjs examples/clean-app --format json

# Broken starter -> catches leaked keys, RLS gaps, config, SEO/og:image & JSX traps (exit 1)
node ./bin/vibecode-launch-preflight.mjs examples/broken-app --format markdown
```

---

## What It Audits (30 Checks Across 5 Categories)

1. **Secrets & Keys (`secrets`, `SEC-01`–`SEC-06`)**: Decoded Supabase `service_role` JWTs, `sb_secret_*`, Stripe `sk_live_`/`sk_test_`/`pk_test_`, AWS/GitHub/AI keys, private env vars prefixed with `NEXT_PUBLIC_`/`VITE_`, committed `.env` secrets, and hardcoded Supabase literals.
2. **Supabase RLS & SQL (`supabase-rls`, `RLS-01`–`RLS-06`)**: `CREATE TABLE` in `public` missing `ENABLE ROW LEVEL SECURITY`, RLS-enabled tables with zero policies, permissive `USING (true)` / `WITH CHECK (true)` policies, `SECURITY DEFINER` functions missing `SET search_path`, unindexed `auth.uid()` columns, and uncached `auth.uid()` calls / `GRANT ALL TO anon`.
3. **Deploy & Routing Config (`deploy-config`, `CFG-01`–`CFG-06`)**: Vite/React SPA fallback rewrites (`vercel.json`, `netlify.toml`, `_redirects`), wildcard CORS `*` with `Allow-Credentials: true` or sensitive `/api/*` routes, missing security headers (`X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `HSTS`, `CSP`), exposed `.js.map` / `productionBrowserSourceMaps: true`, and `ignoreBuildErrors` / `ignoreDuringBuilds` bypasses.
4. **SEO & AI Discovery (`seo-llmo`, `SEO-01`–`SEO-06`)**: `robots.txt` / `app/robots.*` blocking crawlers, `sitemap.xml` / `app/sitemap.*` validation, `public/llms.txt` readiness, `GPTBot` / `OAI-SearchBot` / `Claude-SearchBot` / `PerplexityBot` directives, OpenGraph metadata without starter placeholders, and zero-dependency binary PNG/JPEG/WebP existence + dimension verification for local `og:image` files.
5. **Hydration & Accessibility (`jsx-a11y`, `JSX-01`–`JSX-06`)**: Unguarded `window.`, `localStorage.`, `sessionStorage.`, `document.`, `Date.now()`, and `Math.random()` in SSR render paths, `<img>` missing `alt` or `width`/`height`, clickable `<div onClick>` / `<span onClick>` missing keyboard semantics, and icon-only `<button>` elements missing `aria-label`.

See [`CHECKLIST.md`](CHECKLIST.md) for the complete 30-rule table and remediation hints.

---

## CLI Options & Exit Codes

```text
vibecode-launch-preflight [target] [options]

  --format <text|json|markdown>  Output format (default: text)
  --json                         Alias for --format json
  --markdown, --md               Alias for --format markdown
  -o, --output <path>            Write report safely (refuses overwriting audited files)
  --fail-on <any|error|none>     Exit 1 on any finding, errors only, or never (default: any)
  --only <categories>            Filter categories (secrets,supabase-rls,deploy-config,seo-llmo,jsx-a11y)
  --skip <categories>            Exclude categories
  --checklist                    Print the 30-point launch preflight checklist
```

| Exit Code | Meaning |
| :--- | :--- |
| `0` | Clean (`0` findings, or `--fail-on none`, or `--fail-on error` with zero errors) |
| `1` | Findings detected under the active `--fail-on` policy |
| `2` | Invalid arguments, missing target directory, unsafe `--output` collision, or remote `http(s)://` URL passed to the offline CLI |

---

## Use in GitHub Actions

Add a launch preflight gate to pull requests with automatic `$GITHUB_STEP_SUMMARY` Markdown tables:

```yaml
- name: Run Vibecode Launch Preflight
  id: preflight
  uses: stqnbapxao-source/vibecode-launch-preflight@v0.1.0
  with:
    target: .
    fail_on: error
    report_path: preflight-report.md
```

Outputs on `steps.preflight.outputs`: `score`, `findings_count`, `errors_count`, `warnings_count`, `exit_code`, and `report_path`.

---

## Post-Deploy Live Browser & Sitemap Verification (Optional)

`vibecode-launch-preflight` never makes network calls or executes browser rendering. Passing a live `https://` URL with `--format json` exits cleanly with code `2` (`REMOTE_URL_UNSUPPORTED_OFFLINE`) and structured `error.next_step` routing to optional live checks (`structmint/localized-font-fallback-map`, `structmint/pagespeed-lighthouse-cwv-auditor`, and `structmint/sitemap-diff-crawl-security-audit`). See [`docs/CLOUD_APIFY.md`](docs/CLOUD_APIFY.md) for pricing and Remote MCP setup.

---

## Local Development & Tests

```bash
node --version   # Node.js >= 20
npm test         # Runs node --test tests/*.test.mjs
```

MIT Licensed — see [`LICENSE`](LICENSE).
