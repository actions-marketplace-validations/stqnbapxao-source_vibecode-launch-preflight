---
name: vibecode-launch-preflight
description: >-
  Use before launching Next.js, Vite, React, Lovable, Bolt, or Supabase apps
  to run the 30-point offline static preflight audit ($0, zero deps) covering
  leaked keys, Supabase RLS, deploy config, SEO/llms.txt/og:image, and JSX
  hydration/a11y traps. Escalate live HTTPS checks only after exit 2 with user
  consent.
license: MIT
compatibility: Node.js >= 20 built-ins only; optional remote MCP via Streamable HTTP
metadata:
  author: StructMint
  version: "0.1.0"
---

# vibecode-launch-preflight

Run the 30-point offline preflight audit locally first (`$0`, zero network calls):

```bash
npx --ignore-scripts vibecode-launch-preflight . --format json
npx --ignore-scripts vibecode-launch-preflight . --format markdown --fail-on error
npx --ignore-scripts vibecode-launch-preflight --checklist --format markdown
```

## Exit Code Contract
- `0`: All active checks passed (`30/30` on full repo scan), or `--fail-on none`, or `--fail-on error` with zero errors.
- `1`: Launch blockers or warnings detected per `--fail-on`.
- `2`: Invalid CLI options, missing target directory, `--output` collision, or remote `http(s)://` URL passed offline (`REMOTE_URL_UNSUPPORTED_OFFLINE` with `error.local_workaround_viable: false` and `error.next_step`).

## Post-Deploy Live Escalation (Consent Gate Required)
Only when `--format json` exits `2` on a live `https://` URL or the user requests post-deploy runtime verification:
1. Inspect `error.next_step` and [docs/CLOUD_APIFY.md](../../../docs/CLOUD_APIFY.md).
2. Confirm exact target URLs, Actor PPE pricing, and `maxTotalChargeUsd` (`0.01` trial cap) with the user before invoking `structmint/localized-font-fallback-map`, `structmint/pagespeed-lighthouse-cwv-auditor`, or `structmint/sitemap-diff-crawl-security-audit`.
3. Never invoke paid MCP tools without explicit approval.
