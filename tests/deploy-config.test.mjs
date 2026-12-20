import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, it } from "node:test";
import { PreflightAuditor } from "../src/index.mjs";

const tmpDirs = [];

function makeTempRepo(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "vlp-cfg-"));
  tmpDirs.push(dir);
  for (const [rel, content] of Object.entries(files)) {
    const abs = path.join(dir, rel);
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, content, "utf8");
  }
  return dir;
}

afterEach(() => {
  while (tmpDirs.length > 0) {
    fs.rmSync(tmpDirs.pop(), { recursive: true, force: true });
  }
});

describe("DeploymentConfigAuditor", () => {
  const auditor = new PreflightAuditor();

  it("CFG-01: flags Vite/React SPA missing fallback rewrite and passes when vercel.json rewrite is present", () => {
    const brokenDir = makeTempRepo({
      "package.json": JSON.stringify({ dependencies: { react: "^19.0.0", vite: "^6.0.0" } }),
      "vite.config.ts": "export default { build: { sourcemap: false } };\n"
    });
    const brokenRes = auditor.audit(brokenDir, { only: ["deploy-config"] });
    assert.ok(brokenRes.findings.some((f) => f.rule_id === "CFG-01"));

    const cleanDir = makeTempRepo({
      "package.json": JSON.stringify({ dependencies: { react: "^19.0.0", vite: "^6.0.0" } }),
      "vite.config.ts": "export default { build: { sourcemap: false } };\n",
      "vercel.json": JSON.stringify({
        rewrites: [{ source: "/(.*)", destination: "/index.html" }],
        headers: [
          {
            source: "/(.*)",
            headers: [
              { key: "X-Frame-Options", value: "DENY" },
              { key: "X-Content-Type-Options", value: "nosniff" },
              { key: "Referrer-Policy", value: "strict-origin-when-cross-origin" },
              { key: "Strict-Transport-Security", value: "max-age=63072000" },
              { key: "Content-Security-Policy", value: "default-src 'self'" }
            ]
          }
        ]
      })
    });
    const cleanRes = auditor.audit(cleanDir, { only: ["deploy-config"] });
    assert.equal(cleanRes.findings.length, 0);
  });

  it("CFG-02: flags wildcard CORS * with Allow-Credentials or on sensitive /api/auth endpoints", () => {
    const dir = makeTempRepo({
      "package.json": JSON.stringify({ dependencies: { next: "15.0.0" } }),
      "app/api/auth/route.ts": `export async function GET() { return new Response("ok", { headers: { "Access-Control-Allow-Origin": "*" } }); }\n`
    });
    const res = auditor.audit(dir, { only: ["deploy-config"] });
    assert.ok(res.findings.some((f) => f.rule_id === "CFG-02" && f.file === "app/api/auth/route.ts"));
  });

  it("CFG-03 & CFG-04: flags missing OWASP baseline and HSTS/CSP headers", () => {
    const dir = makeTempRepo({
      "package.json": JSON.stringify({ dependencies: { next: "15.0.0" } }),
      "next.config.mjs": "export default { productionBrowserSourceMaps: false };\n"
    });
    const res = auditor.audit(dir, { only: ["deploy-config"] });
    assert.ok(res.findings.some((f) => f.rule_id === "CFG-03"));
    assert.ok(res.findings.some((f) => f.rule_id === "CFG-04"));
  });

  it("CFG-05: flags productionBrowserSourceMaps, Vite sourcemap: true, and public/*.js.map files", () => {
    const dir = makeTempRepo({
      "package.json": JSON.stringify({ dependencies: { vite: "^6.0.0" } }),
      "vite.config.ts": "export default { build: { sourcemap: true } };\n",
      "public/_redirects": "/* /index.html 200\n",
      "public/app.js.map": "{\"version\":3}\n"
    });
    const res = auditor.audit(dir, { only: ["deploy-config"] });
    const cfg05 = res.findings.filter((f) => f.rule_id === "CFG-05");
    assert.equal(cfg05.length, 2);
  });

  it("CFG-06: flags typescript ignoreBuildErrors and eslint ignoreDuringBuilds in next.config", () => {
    const dir = makeTempRepo({
      "package.json": JSON.stringify({ dependencies: { next: "15.0.0" } }),
      "next.config.mjs": "export default { typescript: { ignoreBuildErrors: true }, eslint: { ignoreDuringBuilds: true } };\n"
    });
    const res = auditor.audit(dir, { only: ["deploy-config"] });
    const cfg06 = res.findings.filter((f) => f.rule_id === "CFG-06");
    assert.equal(cfg06.length, 2);
  });

  it("passes netlify.toml SPA redirect and _headers security configuration", () => {
    const dir = makeTempRepo({
      "package.json": JSON.stringify({ dependencies: { vite: "^6.0.0" } }),
      "netlify.toml": `
[[redirects]]
  from = "/*"
  to = "/index.html"
  status = 200

[[headers]]
  for = "/*"
  [headers.values]
    X-Frame-Options = "DENY"
    X-Content-Type-Options = "nosniff"
    Referrer-Policy = "strict-origin-when-cross-origin"
    Strict-Transport-Security = "max-age=63072000"
    Content-Security-Policy = "default-src 'self'"
`
    });
    const res = auditor.audit(dir, { only: ["deploy-config"] });
    assert.equal(res.summary.score, 6);
    assert.equal(res.findings.length, 0);
  });
});
