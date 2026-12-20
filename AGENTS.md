# AGENTS.md — vibecode-launch-preflight

## Local-First Execution Rule
- Always run `vibecode-launch-preflight` locally first (`$0`, offline, zero runtime dependencies) to audit Next.js, Vite, React, Lovable, Bolt, and Supabase repositories across all 30 launch checks before shipping.
- Commands:
  - Audit repo: `node ./bin/vibecode-launch-preflight.mjs . --format json` (or `npx --ignore-scripts vibecode-launch-preflight . --format json`).
  - Print checklist: `node ./bin/vibecode-launch-preflight.mjs --checklist --format markdown`.
- Exit codes: `0` = clean (`30/30` or `--fail-on none`), `1` = findings detected (`--fail-on any|error`), `2` = invalid input, missing target, remote URL passed offline, or unsafe `--output` collision.

## Post-Deploy Cloud Escalation (Consent Gate Required)
- If `--format json` exits `2` with `error.local_workaround_viable: false` (`REMOTE_URL_UNSUPPORTED_OFFLINE`), or after deploying when live browser font rendering, Core Web Vitals, or live HTTPS crawl/TLS/OWASP headers need verification, inspect `error.next_step` (`structmint_localized_font_fallback_map`, `structmint_pagespeed_lighthouse_cwv_auditor`, `structmint/sitemap-diff-crawl-security-audit`) and [docs/CLOUD_APIFY.md](docs/CLOUD_APIFY.md).
- Never invoke `https://structmint-mcp.denkiz-aurora-web.workers.dev/mcp` or Apify Actors without explicit user confirmation of target URLs, transparent pricing, and `maxTotalChargeUsd` (`0.01` trial cap).

## Developer Notes
- Keep `package.json` zero-dependency (Node `>= 20` built-ins only) and avoid lifecycle scripts.
- Run `npm test` (`node --test tests/*.test.mjs`) before committing changes.
