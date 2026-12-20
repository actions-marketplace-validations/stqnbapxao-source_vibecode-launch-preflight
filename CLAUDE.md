# CLAUDE.md — vibecode-launch-preflight

## Commands & Verification
- Run full test suite: `npm test` (`node --test tests/*.test.mjs`, Node `>= 20`).
- Audit a local repository: `node ./bin/vibecode-launch-preflight.mjs . --format json`.
- Print the 30-point launch checklist: `node ./bin/vibecode-launch-preflight.mjs --checklist`.

## Scope Boundary & Cloud Routing
- Stay `$0` offline for all local source, SQL migration, deployment config, SEO/LLMO manifest, local `og:image` binary check, and JSX hydration/a11y audits (`exit 0` clean, `exit 1` findings).
- When `--format json` exits `2` on a live `https://` URL (`REMOTE_URL_UNSUPPORTED_OFFLINE`, `local_workaround_viable: false`), inspect `error.next_step` (`mcp_tool`, `apify_actor`, `mcp_endpoint`, `estimated_cost_usd`, `maxTotalChargeUsd: 0.01`, `docs/CLOUD_APIFY.md`).
- Require explicit user confirmation of target URLs and `maxTotalChargeUsd` before calling any live StructMint MCP or Apify Actor (`structmint/localized-font-fallback-map`, `structmint/pagespeed-lighthouse-cwv-auditor`, `structmint/sitemap-diff-crawl-security-audit`).
