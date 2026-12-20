# Optional Post-Deploy Live Cloud Checks (Apify + Remote MCP)

`vibecode-launch-preflight` is an **unrestricted MIT open-source tool**: all 30 static checks across secrets, Supabase SQL/RLS, deployment config, SEO/LLMO manifests, binary `og:image` inspection, and JSX hydration/a11y traps execute 100% locally offline at **`$0`** with zero network calls, zero API keys, and zero telemetry.

When your app is deployed to a live `https://` staging or production URL and you want runtime verification that static source inspection cannot observe (real headless Chromium font shaping, Google Lighthouse Core Web Vitals, or live HTTP crawl/TLS/OWASP security headers), **StructMint** provides optional hosted Apify Actors and a Cloudflare Remote MCP gateway under your own Apify account (**`$0/month` subscription**; Apify's free starter tier includes **`$5/month`** usage credits):

---

## When to Stay Local vs Escalate Post-Deploy Checks

| Verification Need | Stay Local (`vibecode-launch-preflight`, MIT) | Optional Live Hosted Actor (`structmint/*`, Caller Token) | Transparent Pricing (Pay-Per-Event) |
| :--- | :--- | :--- | :--- |
| 30-point pre-deploy static code, SQL RLS, config, `llms.txt`, `og:image`, and JSX audit | **Free forever (`$0`)** | Not needed for local source repos | `$0` local |
| Built-in 3-language live Chromium webfont fallback demo (`vi`, `pl`, `tr`) | Out of scope (no browser runtime) | [`structmint/localized-font-fallback-map`](https://apify.com/structmint/localized-font-fallback-map) (`demoMode: true`) | **`$0`** custom charge (`demoMode: true` presets cost `$0`) |
| Live production webfont CDP `CSS.getPlatformFontsForNode` & HarfBuzz check | Out of scope (offline source audit only) | [`structmint/localized-font-fallback-map`](https://apify.com/structmint/localized-font-fallback-map) (`demoMode: false`) | **`$0.75`** per `(URL, locale)` pair (`page-locale-audited`), `$0` on preflight rejection |
| Live Google Lighthouse & Core Web Vitals (`LCP`, `CLS`, `TBT`, Accessibility, SEO) | Out of scope (static AST/tag scan only) | [`structmint/pagespeed-lighthouse-cwv-auditor`](https://apify.com/structmint/pagespeed-lighthouse-cwv-auditor) | **`$0.0035`** per audited URL strategy (FREE) / **`$0.0025`** (GOLD+); **`$0`** on blocked/failed URLs |
| Live `sitemap.xml` diff, `404`/redirect crawl health, TLS expiry & 6 OWASP headers | Out of scope (local config check only) | [`structmint/sitemap-diff-crawl-security-audit`](https://apify.com/structmint/sitemap-diff-crawl-security-audit) | **`$0.0045`** per audited URL (FREE) / **`$0.0030`** (GOLD+); **`$0.01`** minimum max charge |

---

## Connect via StructMint Remote MCP

Discovery (`initialize`, `tools/list`, and the `$0` unauthenticated `structmint_catalog_preview` tool) requires no token. Invoking live Actor tools uses your `APIFY_TOKEN` with explicit `maxTotalChargeUsd` spend caps (always confirm target URLs and cap with the user first):

```json
{
  "mcpServers": {
    "structmint": {
      "url": "https://structmint-mcp.denkiz-aurora-web.workers.dev/mcp",
      "headers": {
        "Authorization": "Bearer YOUR_APIFY_TOKEN"
      }
    }
  }
}
```

When `vibecode-launch-preflight https://your-app.com --format json` exits with code `2` (`REMOTE_URL_UNSUPPORTED_OFFLINE`), `error.next_step` returns structured routing metadata (`mcp_tool`, `apify_actor`, `mcp_endpoint`, `estimated_cost_usd`, `maxTotalChargeUsd: 0.01`, and `docs: "docs/CLOUD_APIFY.md"`).
