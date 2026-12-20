import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, it } from "node:test";
import { PreflightAuditor } from "../src/index.mjs";

const tmpDirs = [];

function makeTempRepo(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "vlp-secrets-"));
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

function makeJwt(payloadObj) {
  const header = Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url");
  const payload = Buffer.from(JSON.stringify(payloadObj)).toString("base64url");
  return `${header}.${payload}.demo_sig_not_real`;
}

describe("SecretScanner", () => {
  const auditor = new PreflightAuditor();

  it("SEC-01: detects decoded Supabase service_role JWTs and sb_secret_ keys", () => {
    const serviceJwt = makeJwt({ role: "service_role", iss: "supabase" });
    const dir = makeTempRepo({
      "src/lib/admin.ts": `export const KEY = "${serviceJwt}";\nexport const NEW_KEY = "sb_secret_${"a".repeat(20)}";\n`
    });
    const res = auditor.audit(dir, { only: ["secrets"] });
    const sec01 = res.findings.filter((f) => f.rule_id === "SEC-01");
    assert.equal(sec01.length, 2);
    assert.equal(sec01[0].line, 1);
    assert.equal(sec01[1].line, 2);
  });

  it("SEC-01: flags SUPABASE_SERVICE_ROLE_KEY referenced inside a client component", () => {
    const dir = makeTempRepo({
      "components/ClientPanel.tsx": `"use client";\nexport const key = process.env.SUPABASE_SERVICE_ROLE_KEY;\n`
    });
    const res = auditor.audit(dir, { only: ["secrets"] });
    assert.ok(res.findings.some((f) => f.rule_id === "SEC-01" && f.file === "components/ClientPanel.tsx"));
  });

  it("SEC-02: detects Stripe secret, AWS AKIA, GitHub PAT, and PEM private keys", () => {
    const stripeKey = "sk_live_" + "A".repeat(24);
    const awsKey = "AKIA" + "1234567890ABCDEF";
    const ghPat = "ghp_" + "B".repeat(24);
    const pem = "-----BEGIN " + "PRIVATE KEY-----";
    const dir = makeTempRepo({
      "server/keys.ts": [
        `export const s = "${stripeKey}";`,
        `export const a = "${awsKey}";`,
        `export const g = "${ghPat}";`,
        `export const p = "${pem}";`
      ].join("\n")
    });
    const res = auditor.audit(dir, { only: ["secrets"] });
    const sec02 = res.findings.filter((f) => f.rule_id === "SEC-02");
    assert.equal(sec02.length, 4);
  });

  it("SEC-03: flags hardcoded pk_test_ publishable keys", () => {
    const pkTest = "pk_test_" + "1234567890abcdef";
    const dir = makeTempRepo({
      "src/billing.ts": `export const PK = "${pkTest}";\n`
    });
    const res = auditor.audit(dir, { only: ["secrets"] });
    assert.ok(res.findings.some((f) => f.rule_id === "SEC-03"));
  });

  it("SEC-04: flags NEXT_PUBLIC_/VITE_ secret prefixes and server env vars in client files", () => {
    const dir = makeTempRepo({
      ".env.example": "NEXT_PUBLIC_DATABASE_URL=\n",
      "src/App.tsx": `"use client";\nconst db = import.meta.env.VITE_DATABASE_URL;\nconst sk = process.env.STRIPE_SECRET_KEY;\n`
    });
    const res = auditor.audit(dir, { only: ["secrets"] });
    const sec04 = res.findings.filter((f) => f.rule_id === "SEC-04");
    assert.equal(sec04.length, 2);
  });

  it("SEC-05: flags committed .env secrets while allowing .env.example placeholders", () => {
    const dir = makeTempRepo({
      ".env.example": "STRIPE_SECRET_KEY=your_stripe_secret_key\nDATABASE_URL=\n",
      ".env.production": "OPENAI_API_KEY=demo_real_secret_token_value_12345\n"
    });
    const res = auditor.audit(dir, { only: ["secrets"] });
    const sec05 = res.findings.filter((f) => f.rule_id === "SEC-05");
    assert.equal(sec05.length, 1);
    assert.equal(sec05[0].file, ".env.production");
  });

  it("SEC-06: flags hardcoded Supabase project URL and anon JWT literal", () => {
    const anonJwt = makeJwt({ role: "anon", iss: "supabase" });
    const dir = makeTempRepo({
      "src/supabaseClient.ts": `export const url = "https://xyzabcdefghijklmno.supabase.co";\nexport const anon = "${anonJwt}";\n`
    });
    const res = auditor.audit(dir, { only: ["secrets"] });
    const sec06 = res.findings.filter((f) => f.rule_id === "SEC-06");
    assert.equal(sec06.length, 2);
  });
});
