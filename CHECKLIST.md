# 30-Point Vibecode Launch Preflight Checklist

Run every check automatically offline (`$0`, zero API keys, zero telemetry):

```bash
npx --ignore-scripts vibecode-launch-preflight . --format markdown
```

---

## 1. Secrets & Keys (`secrets`)

| ID | Severity | Check | Remediation |
| :--- | :--- | :--- | :--- |
| `SEC-01` | error | No Supabase `service_role` JWT (`role: "service_role"`), `sb_secret_*`, or hardcoded `SUPABASE_SERVICE_ROLE_KEY` | Keep `service_role` strictly in server-only runtime env vars and rotate leaked tokens |
| `SEC-02` | error | No hardcoded `sk_live_`, `sk_test_`, `rk_live_`, `rk_test_`, AWS `AKIA`, GitHub PATs, AI keys, or PEM private keys | Remove literals from source control and inject via hosting secret manager |
| `SEC-03` | error | No hardcoded Stripe test publishable keys (`pk_test_*`) shipped to launch | Load publishable keys via `NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY` / `VITE_STRIPE_PUBLISHABLE_KEY` |
| `SEC-04` | error | No private secrets exposed via `NEXT_PUBLIC_*`, `VITE_*`, `REACT_APP_*`, `EXPO_PUBLIC_*`, or `"use client"` files | Strip public prefixes and move secret access to server Route Handlers or edge functions |
| `SEC-05` | error | No real secret tokens or DB passwords committed in `.env`, `.env.local`, or `.env.production` | Keep empty placeholders in `.env.example` and add `.env*` to `.gitignore` |
| `SEC-06` | warning | No hardcoded Supabase project URL or `anon` JWT literals in source code | Read URL and anon key from environment variables |

---

## 2. Supabase RLS & SQL (`supabase-rls`)

| ID | Severity | Check | Remediation |
| :--- | :--- | :--- | :--- |
| `RLS-01` | error | Every `CREATE TABLE` in `public` schema has `ENABLE ROW LEVEL SECURITY` | Add `ALTER TABLE public.<table> ENABLE ROW LEVEL SECURITY;` |
| `RLS-02` | error | Every RLS-enabled table defines at least one `CREATE POLICY` | Define explicit least-privilege `CREATE POLICY` statements |
| `RLS-03` | error | No permissive `USING (true)` or `WITH CHECK (true)` policies on `anon`, `authenticated`, or `PUBLIC` | Scope policies to owner/tenant predicates such as `(SELECT auth.uid()) = user_id` |
| `RLS-04` | error | Every `SECURITY DEFINER` SQL function pins `SET search_path` | Add `SET search_path = ''` and schema-qualify object references |
| `RLS-05` | warning | Every column compared with `auth.uid()` in RLS policies is indexed or primary key | Add `CREATE INDEX idx_<table>_<col> ON public.<table> (<col>);` |
| `RLS-06` | warning | Policies cache `auth.uid()`/`auth.jwt()` with `(SELECT ...)` and avoid `GRANT ALL TO anon/PUBLIC` | Wrap calls as `(SELECT auth.uid())` and grant minimal privileges |

---

## 3. Deploy & Routing Config (`deploy-config`)

| ID | Severity | Check | Remediation |
| :--- | :--- | :--- | :--- |
| `CFG-01` | error | Vite/React SPAs configure deep-link fallback rewrites to `/index.html` | Configure `vercel.json` `rewrites`, `netlify.toml` `[[redirects]]`, or `public/_redirects` |
| `CFG-02` | error | No wildcard CORS (`*`) paired with `Allow-Credentials: true` or sensitive `/api/auth`, `/api/admin`, `/api/billing` routes | Restrict `Access-Control-Allow-Origin` to trusted production origins |
| `CFG-03` | warning | Baseline security headers (`X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`) present | Add headers in `next.config.*`, `vercel.json`, `netlify.toml`, or `public/_headers` |
| `CFG-04` | warning | Transport & content hardening headers (`Strict-Transport-Security`, `Content-Security-Policy`) declared | Configure HSTS and CSP headers before launch |
| `CFG-05` | error | No exposed client source maps (`productionBrowserSourceMaps: true`, Vite `sourcemap: true`, or `public/*.map`) | Set `productionBrowserSourceMaps: false` / Vite `sourcemap: "hidden"` and remove `.map` files from `public/` |
| `CFG-06` | warning | No `typescript.ignoreBuildErrors: true` or `eslint.ignoreDuringBuilds: true` bypasses in `next.config.*` | Resolve compiler/lint failures and remove ignore flags |

---

## 4. Launch SEO & AI Discovery (`seo-llmo`)

| ID | Severity | Check | Remediation |
| :--- | :--- | :--- | :--- |
| `SEO-01` | error | `public/robots.txt` or `app/robots.*` exists and does not set `User-agent: *` + `Disallow: /` | Allow public routes while disallowing private `/api/` or `/admin/` paths |
| `SEO-02` | warning | Valid `public/sitemap.xml` or `app/sitemap.*` present without `localhost` placeholder URLs | Generate canonical HTTPS sitemap URLs and reference them in `robots.txt` |
| `SEO-03` | warning | `public/llms.txt` exists with `# Title`, `> Summary`, and Markdown links | Create `public/llms.txt` per `llmstxt.org` conventions |
| `SEO-04` | warning | `robots.txt` explicitly declares policy for `GPTBot`, `OAI-SearchBot`, `Claude-SearchBot`, `PerplexityBot` | Add explicit `Allow: /` (or intentional rules) for AI search crawlers |
| `SEO-05` | error | OpenGraph metadata (`og:title`, `og:description`, `og:image`) configured without starter placeholders | Replace `Create Next App` / `Vite + React` / `Lovable App` defaults with product metadata |
| `SEO-06` | error | Local `og:image` exists on disk and passes binary PNG/JPEG/WebP dimensions check (`>= 600x315`) | Ship a valid `1200x630` PNG, JPEG, or WebP asset at `public/og-image.png` or `app/opengraph-image.png` |

---

## 5. Static Hydration & Accessibility (`jsx-a11y`)

| ID | Severity | Check | Remediation |
| :--- | :--- | :--- | :--- |
| `JSX-01` | error | No unguarded `window.`, `localStorage.`, `sessionStorage.`, or `document.` in SSR render path | Move into `useEffect`/handlers or guard with `typeof window !== "undefined"` |
| `JSX-02` | error | No nondeterministic `Date.now()` or `Math.random()` inside render path | Move into `useEffect`, server props, or React `useId()` |
| `JSX-03` | warning | Every `<img>` specifies an `alt` attribute | Add descriptive `alt` text (or `alt=""` if decorative) |
| `JSX-04` | warning | Every `<img>` specifies explicit `width` and `height` attributes | Set intrinsic dimensions or use `next/image` to eliminate CLS |
| `JSX-05` | warning | Clickable `<div onClick>` / `<span onClick>` elements include keyboard semantics | Use `<button type="button">` or add `role`, `tabIndex`, and `onKeyDown` |
| `JSX-06` | warning | Icon-only `<button>` elements include `aria-label`, `aria-labelledby`, `title`, or `sr-only` text | Provide an accessible label on every icon button |
