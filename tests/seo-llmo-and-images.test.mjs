import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, it } from "node:test";
import { PreflightAuditor, inspectImageDimensionsFromBuffer } from "../src/index.mjs";

const tmpDirs = [];

function makeTempRepo(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "vlp-seo-"));
  tmpDirs.push(dir);
  for (const [rel, content] of Object.entries(files)) {
    const abs = path.join(dir, rel);
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, content);
  }
  return dir;
}

function buildPngHeader(width, height) {
  const buf = Buffer.alloc(32);
  Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]).copy(buf, 0);
  buf.writeUInt32BE(13, 8);
  buf.write("IHDR", 12, "ascii");
  buf.writeUInt32BE(width, 16);
  buf.writeUInt32BE(height, 20);
  return buf;
}

function buildJpegHeader(width, height) {
  return Buffer.from([
    0xff, 0xd8, // SOI
    0xff, 0xe0, 0x00, 0x06, 0x4a, 0x46, 0x49, 0x46, // APP0
    0xff, 0xc0, 0x00, 0x0b, 0x08, // SOF0
    (height >> 8) & 0xff, height & 0xff,
    (width >> 8) & 0xff, width & 0xff,
    0x03, 0x01, 0x11, 0x00
  ]);
}

function buildWebpVp8x(width, height) {
  const buf = Buffer.alloc(30);
  buf.write("RIFF", 0, "ascii");
  buf.writeUInt32LE(22, 4);
  buf.write("WEBP", 8, "ascii");
  buf.write("VP8X", 12, "ascii");
  buf.writeUInt32LE(10, 16);
  buf.writeUIntLE(width - 1, 24, 3);
  buf.writeUIntLE(height - 1, 27, 3);
  return buf;
}

afterEach(() => {
  while (tmpDirs.length > 0) {
    fs.rmSync(tmpDirs.pop(), { recursive: true, force: true });
  }
});

describe("SeoLlmoAuditor & Binary Image Parser", () => {
  const auditor = new PreflightAuditor();

  it("parses valid PNG, JPEG, and WebP dimensions purely from buffers", () => {
    const png = inspectImageDimensionsFromBuffer(buildPngHeader(1200, 630));
    assert.deepEqual({ valid: png.valid, format: png.format, width: png.width, height: png.height }, { valid: true, format: "png", width: 1200, height: 630 });

    const jpg = inspectImageDimensionsFromBuffer(buildJpegHeader(1200, 630));
    assert.deepEqual({ valid: jpg.valid, format: jpg.format, width: jpg.width, height: jpg.height }, { valid: true, format: "jpeg", width: 1200, height: 630 });

    const webp = inspectImageDimensionsFromBuffer(buildWebpVp8x(1280, 720));
    assert.deepEqual({ valid: webp.valid, format: webp.format, width: webp.width, height: webp.height }, { valid: true, format: "webp", width: 1280, height: 720 });
  });

  it("rejects corrupted or HTML-404 disguised og:image binaries", () => {
    const bad = inspectImageDimensionsFromBuffer(Buffer.from("<html>404 Not Found</html>", "utf8"));
    assert.equal(bad.valid, false);
    assert.equal(bad.format, "unknown");
  });

  it("SEO-01 & SEO-04: flags Disallow: / and blocked AI search crawlers", () => {
    const dir = makeTempRepo({
      "public/robots.txt": "User-agent: *\nDisallow: /\n\nUser-agent: OAI-SearchBot\nDisallow: /\n"
    });
    const res = auditor.audit(dir, { only: ["seo-llmo"] });
    assert.ok(res.findings.some((f) => f.rule_id === "SEO-01"));
    assert.ok(res.findings.some((f) => f.rule_id === "SEO-04" && /OAI-SearchBot/.test(f.message)));
  });

  it("SEO-02 & SEO-03: flags localhost sitemap URLs and incomplete llms.txt", () => {
    const dir = makeTempRepo({
      "public/robots.txt": "User-agent: *\nAllow: /\n\nUser-agent: GPTBot\nAllow: /\n",
      "public/sitemap.xml": "<urlset><url><loc>http://localhost:3000/</loc></url></urlset>",
      "public/llms.txt": "coming soon"
    });
    const res = auditor.audit(dir, { only: ["seo-llmo"] });
    assert.ok(res.findings.some((f) => f.rule_id === "SEO-02"));
    assert.ok(res.findings.some((f) => f.rule_id === "SEO-03"));
  });

  it("SEO-05 & SEO-06: flags starter placeholder titles and missing local og:image", () => {
    const dir = makeTempRepo({
      "index.html": `
        <html><head>
          <title>Vite + React</title>
          <meta property="og:title" content="Vite + React" />
          <meta property="og:description" content="Starter" />
          <meta property="og:image" content="/og-missing.png" />
        </head></html>
      `
    });
    const res = auditor.audit(dir, { only: ["seo-llmo"] });
    assert.ok(res.findings.some((f) => f.rule_id === "SEO-05"));
    assert.ok(res.findings.some((f) => f.rule_id === "SEO-06"));
  });

  it("SEO-06: warns when local og:image is undersized (< 600x315)", () => {
    const dir = makeTempRepo({
      "public/robots.txt": "User-agent: *\nAllow: /\nUser-agent: GPTBot\nAllow: /\n",
      "public/sitemap.xml": "<urlset><url><loc>https://prod.example.com/</loc></url></urlset>",
      "public/llms.txt": "# Prod\n> Launch app\n- [Home](https://prod.example.com/)\n",
      "public/og.png": buildPngHeader(300, 150),
      "index.html": `
        <html><head>
          <title>Prod App</title>
          <meta property="og:title" content="Prod App" />
          <meta property="og:description" content="Fast product" />
          <meta property="og:image" content="/og.png" />
        </head></html>
      `
    });
    const res = auditor.audit(dir, { only: ["seo-llmo"] });
    const seo06 = res.findings.filter((f) => f.rule_id === "SEO-06");
    assert.equal(seo06.length, 1);
    assert.equal(seo06[0].severity, "warning");
    assert.match(seo06[0].message, /300x150/);
  });

  it("passes 6/6 on Next.js app/robots.ts, app/sitemap.ts, and app/opengraph-image.png conventions", () => {
    const dir = makeTempRepo({
      "app/robots.ts": `export default function robots() { return { rules: [{ userAgent: ["*", "GPTBot", "OAI-SearchBot", "Claude-SearchBot", "PerplexityBot"], allow: "/" }] }; }\n`,
      "app/sitemap.ts": `export default function sitemap() { return [{ url: "https://prod.example.com/" }]; }\n`,
      "public/llms.txt": "# Prod\n> Fast tool\n- [Home](https://prod.example.com/)\n",
      "app/opengraph-image.png": buildPngHeader(1200, 630),
      "app/layout.tsx": `export const metadata = { openGraph: { title: "Prod", description: "Launch fast" } };\n`
    });
    const res = auditor.audit(dir, { only: ["seo-llmo"] });
    assert.equal(res.summary.score, 6);
    assert.equal(res.findings.length, 0);
  });
});
