import path from "node:path";
import { Finding } from "../models.mjs";

const CODE_EXTENSIONS = new Set([".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".html", ".htm", ".json", ".toml", ".yaml", ".yml"]);
const SOURCE_ONLY_EXTENSIONS = new Set([".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".html", ".htm"]);

const JWT_RE = /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}\b/g;
const SB_SECRET_RE = /\bsb_secret_[A-Za-z0-9_-]{16,}\b/g;
const HARDCODED_SERVICE_ROLE_RE = /\bSUPABASE_SERVICE_ROLE_KEY\s*[:=]\s*["'`]([^"'`\s]+)["'`]/g;
const PRIVATE_SECRET_RE =
  /\b(?:(?:sk_live|sk_test|rk_live|rk_test)_[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16}|(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|sk-ant-[A-Za-z0-9_-]{16,}|sk-proj-[A-Za-z0-9_-]{16,}|xox[baprs]-[A-Za-z0-9-]{12,})\b|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g;
const PK_TEST_RE = /\bpk_test_[A-Za-z0-9]{16,}\b/g;
const PUBLIC_SECRET_PREFIX_RE =
  /\b(?:NEXT_PUBLIC|VITE|REACT_APP|EXPO_PUBLIC)_[A-Z0-9_]*(?:SERVICE_ROLE|PRIVATE_KEY|SECRET_KEY|API_SECRET|DATABASE_URL|POSTGRES_URL|WEBHOOK_SECRET|JWT_SECRET|ADMIN_KEY|STRIPE_SECRET|OPENAI_API_KEY|ANTHROPIC_API_KEY|RESEND_API_KEY)[A-Z0-9_]*\b/g;
const CLIENT_SERVER_ENV_READ_RE =
  /\b(?:process\.env|import\.meta\.env)\.(?:SUPABASE_SERVICE_ROLE_KEY|STRIPE_SECRET_KEY|STRIPE_WEBHOOK_SECRET|DATABASE_URL|POSTGRES_URL|OPENAI_API_KEY|ANTHROPIC_API_KEY|JWT_SECRET|RESEND_API_KEY)\b/g;
const SUPABASE_URL_LITERAL_RE = /https:\/\/[a-z0-9]{15,}\.supabase\.co\b/g;

/**
 * Determine whether a string looks like a harmless documentation placeholder.
 * @param {string} val Candidate secret value.
 * @returns {boolean}
 */
function isPlaceholder(val) {
  const cleaned = val.trim().replace(/^["']|["']$/g, "").toLowerCase();
  if (!cleaned) return true;
  if (/^<.*>$/.test(cleaned)) return true;
  return (
    cleaned.includes("your_") ||
    cleaned.includes("your-") ||
    cleaned.includes("replace_") ||
    cleaned.includes("placeholder") ||
    cleaned.includes("changeme") ||
    cleaned === "example" ||
    cleaned === "dummy" ||
    /^x{4,}$/.test(cleaned)
  );
}

/**
 * Decode a JWT payload if valid base64url JSON.
 * @param {string} token JWT string.
 * @returns {Record<string, unknown>|null}
 */
function decodeJwtPayload(token) {
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  try {
    const jsonText = Buffer.from(parts[1], "base64url").toString("utf8");
    const parsed = JSON.parse(jsonText);
    return typeof parsed === "object" && parsed !== null ? parsed : null;
  } catch {
    return null;
  }
}

/**
 * Determine whether a file runs in or bundles to browser client code.
 * @param {string} relPath Relative file path.
 * @param {string} text File contents.
 * @returns {boolean}
 */
function isClientSurfaceFile(relPath, text) {
  const head = text.slice(0, 400);
  if (/["']use client["']/.test(head)) return true;
  if (/["']use server["']/.test(head)) return false;
  if (/^(?:app|src\/app|pages|src\/pages)\/api\//.test(relPath)) return false;
  if (/(?:^|\/)(?:server|actions)\//.test(relPath) || /\.server\./.test(relPath)) return false;
  if (
    /^(?:src\/components|components|public|src\/client|client)\//.test(relPath) ||
    relPath === "index.html" ||
    /\.(?:tsx|jsx)$/.test(relPath)
  ) {
    return true;
  }
  return false;
}

/**
 * Determine if `.env*` filename is a non-secret example template.
 * @param {string} baseName File basename.
 * @returns {boolean}
 */
function isEnvTemplate(baseName) {
  return (
    baseName === ".env.example" ||
    baseName === ".env.sample" ||
    baseName === ".env.template" ||
    baseName.endsWith(".example")
  );
}

/**
 * Audits repository source files, configs, and .env files for leaked secrets,
 * Supabase service_role tokens, test payment keys, and client-side secret exposure.
 */
export class SecretScanner {
  /**
   * Run all 6 secret checks (SEC-01..SEC-06) against collected repository files.
   * @param {import("../utils/file-collector.mjs").RepoFileCollector} collector Repository collector.
   * @returns {Finding[]}
   */
  audit(collector) {
    /** @type {Finding[]} */
    const findings = [];

    const gitignoreText = collector.hasFile(".gitignore") ? (collector.readText(".gitignore") ?? "") : "";
    const envGitignored = /(?:^|\n)\s*\.env(?:\*|\..+)?\s*(?:\n|$)/.test(gitignoreText);

    const files = collector.filterFiles((relPath) => {
      const base = path.posix.basename(relPath);
      if (base.startsWith(".env")) return true;
      const ext = path.posix.extname(base).toLowerCase();
      return CODE_EXTENSIONS.has(ext);
    });

    for (const relPath of files) {
      const base = path.posix.basename(relPath);
      const isTemplate = isEnvTemplate(base);
      const text = collector.readText(relPath);
      if (!text) continue;

      const isEnv = base.startsWith(".env");
      const ext = path.posix.extname(base).toLowerCase();
      const isSourceFile = SOURCE_ONLY_EXTENSIONS.has(ext);
      const isClient = isSourceFile && isClientSurfaceFile(relPath, text);

      if (!isTemplate) {
        this.#scanJwtAndServiceRole(collector, relPath, text, isClient, findings);
        this.#scanPrivateAndTestKeys(collector, relPath, text, findings);
      }

      this.#scanClientExposure(collector, relPath, text, isClient, isTemplate, findings);

      if (isEnv && !isTemplate) {
        this.#scanCommittedEnvFile(collector, relPath, text, envGitignored, findings);
      }

      if (isSourceFile) {
        this.#scanHardcodedSupabaseConfig(collector, relPath, text, findings);
      }
    }

    return findings;
  }

  /**
   * Scan for SEC-01 (service_role JWTs, sb_secret_, hardcoded SUPABASE_SERVICE_ROLE_KEY).
   * @param {import("../utils/file-collector.mjs").RepoFileCollector} collector
   * @param {string} relPath
   * @param {string} text
   * @param {boolean} isClient
   * @param {Finding[]} findings
   */
  #scanJwtAndServiceRole(collector, relPath, text, isClient, findings) {
    for (const match of text.matchAll(JWT_RE)) {
      const token = match[0];
      const payload = decodeJwtPayload(token);
      if (payload && payload.role === "service_role") {
        const loc = collector.locate(relPath, match.index ?? 0);
        findings.push(
          new Finding({
            ruleId: "SEC-01",
            category: "secrets",
            severity: "error",
            file: relPath,
            line: loc.line,
            column: loc.column,
            message: "Supabase service_role JWT detected in repository file (bypasses all Row Level Security)."
          })
        );
      }
    }

    for (const match of text.matchAll(SB_SECRET_RE)) {
      const loc = collector.locate(relPath, match.index ?? 0);
      findings.push(
        new Finding({
          ruleId: "SEC-01",
          category: "secrets",
          severity: "error",
          file: relPath,
          line: loc.line,
          column: loc.column,
          message: "Supabase secret key (sb_secret_*) detected in repository file."
        })
      );
    }

    for (const match of text.matchAll(HARDCODED_SERVICE_ROLE_RE)) {
      const val = match[1] ?? "";
      if (!isPlaceholder(val)) {
        const loc = collector.locate(relPath, match.index ?? 0);
        findings.push(
          new Finding({
            ruleId: "SEC-01",
            category: "secrets",
            severity: "error",
            file: relPath,
            line: loc.line,
            column: loc.column,
            message: "Hardcoded SUPABASE_SERVICE_ROLE_KEY literal detected."
          })
        );
      }
    }

    if (isClient && /\bSUPABASE_SERVICE_ROLE_KEY\b/.test(text)) {
      const idx = text.search(/\bSUPABASE_SERVICE_ROLE_KEY\b/);
      const loc = collector.locate(relPath, idx);
      findings.push(
        new Finding({
          ruleId: "SEC-01",
          category: "secrets",
          severity: "error",
          file: relPath,
          line: loc.line,
          column: loc.column,
          message: "SUPABASE_SERVICE_ROLE_KEY referenced inside client-side file."
        })
      );
    }
  }

  /**
   * Scan for SEC-02 (private secret tokens) and SEC-03 (pk_test_ publishable keys).
   * @param {import("../utils/file-collector.mjs").RepoFileCollector} collector
   * @param {string} relPath
   * @param {string} text
   * @param {Finding[]} findings
   */
  #scanPrivateAndTestKeys(collector, relPath, text, findings) {
    for (const match of text.matchAll(PRIVATE_SECRET_RE)) {
      if (isPlaceholder(match[0])) continue;
      const loc = collector.locate(relPath, match.index ?? 0);
      findings.push(
        new Finding({
          ruleId: "SEC-02",
          category: "secrets",
          severity: "error",
          file: relPath,
          line: loc.line,
          column: loc.column,
          message: `Hardcoded secret credential detected (${match[0].slice(0, 12)}...).`
        })
      );
    }

    for (const match of text.matchAll(PK_TEST_RE)) {
      if (isPlaceholder(match[0])) continue;
      const loc = collector.locate(relPath, match.index ?? 0);
      findings.push(
        new Finding({
          ruleId: "SEC-03",
          category: "secrets",
          severity: "error",
          file: relPath,
          line: loc.line,
          column: loc.column,
          message: `Hardcoded Stripe test publishable key (${match[0].slice(0, 12)}...) found; replace with env-configured live key.`
        })
      );
    }
  }

  /**
   * Scan for SEC-04 (public-prefixed secret env vars and server env vars in client files).
   * @param {import("../utils/file-collector.mjs").RepoFileCollector} collector
   * @param {string} relPath
   * @param {string} text
   * @param {boolean} isClient
   * @param {boolean} isTemplate
   * @param {Finding[]} findings
   */
  #scanClientExposure(collector, relPath, text, isClient, isTemplate, findings) {
    if (!isTemplate) {
      for (const match of text.matchAll(PUBLIC_SECRET_PREFIX_RE)) {
        const loc = collector.locate(relPath, match.index ?? 0);
        findings.push(
          new Finding({
            ruleId: "SEC-04",
            category: "secrets",
            severity: "error",
            file: relPath,
            line: loc.line,
            column: loc.column,
            message: `Client-exposed env variable "${match[0]}" embeds a private secret in the browser bundle.`
          })
        );
      }
    }

    if (isClient) {
      for (const match of text.matchAll(CLIENT_SERVER_ENV_READ_RE)) {
        const loc = collector.locate(relPath, match.index ?? 0);
        findings.push(
          new Finding({
            ruleId: "SEC-04",
            category: "secrets",
            severity: "error",
            file: relPath,
            line: loc.line,
            column: loc.column,
            message: `Server-only secret "${match[0]}" referenced in client component or browser code.`
          })
        );
      }

      const adminMatch = /\bsupabase\.auth\.admin\b/.exec(text);
      if (adminMatch) {
        const loc = collector.locate(relPath, adminMatch.index);
        findings.push(
          new Finding({
            ruleId: "SEC-04",
            category: "secrets",
            severity: "error",
            file: relPath,
            line: loc.line,
            column: loc.column,
            message: "supabase.auth.admin API called inside client component."
          })
        );
      }
    }
  }

  /**
   * Scan non-template .env files for SEC-05 (committed/present real secrets).
   * @param {import("../utils/file-collector.mjs").RepoFileCollector} collector
   * @param {string} relPath
   * @param {string} text
   * @param {boolean} envGitignored
   * @param {Finding[]} findings
   */
  #scanCommittedEnvFile(collector, relPath, text, envGitignored, findings) {
    const lines = text.split(/\r?\n/);
    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i].trim();
      if (!line || line.startsWith("#")) continue;
      const eqIdx = line.indexOf("=");
      if (eqIdx === -1) continue;
      const key = line.slice(0, eqIdx).trim();
      const rawVal = line.slice(eqIdx + 1).trim();
      if (isPlaceholder(rawVal)) continue;

      const isSensitiveKey =
        /(?:SECRET|SERVICE_ROLE|PRIVATE_KEY|PASSWORD|TOKEN|DATABASE_URL|POSTGRES_URL|WEBHOOK|API_KEY)/i.test(key);
      const hasSecretShape =
        /^(?:["']?)(?:eyJ[A-Za-z0-9_-]{8,}\.|(?:sk|rk|pk)_(?:live|test)_|postgres(?:ql)?:\/\/[^:]+:[^@]+@|mongodb(?:\+srv)?:\/\/[^:]+:[^@]+@|sb_secret_|AKIA|ghp_)/.test(
          rawVal
        );

      if (isSensitiveKey && (rawVal.replace(/^["']|["']$/g, "").length >= 12 || hasSecretShape)) {
        const ignoreNote = envGitignored ? "" : " and .env is not covered by .gitignore";
        findings.push(
          new Finding({
            ruleId: "SEC-05",
            category: "secrets",
            severity: "error",
            file: relPath,
            line: i + 1,
            column: 1,
            message: `Sensitive environment value "${key}" found in ${relPath}${ignoreNote}.`
          })
        );
      }
    }
  }

  /**
   * Scan source files for SEC-06 (hardcoded Supabase URLs or anon JWT literals).
   * @param {import("../utils/file-collector.mjs").RepoFileCollector} collector
   * @param {string} relPath
   * @param {string} text
   * @param {Finding[]} findings
   */
  #scanHardcodedSupabaseConfig(collector, relPath, text, findings) {
    for (const match of text.matchAll(SUPABASE_URL_LITERAL_RE)) {
      const loc = collector.locate(relPath, match.index ?? 0);
      findings.push(
        new Finding({
          ruleId: "SEC-06",
          category: "secrets",
          severity: "warning",
          file: relPath,
          line: loc.line,
          column: loc.column,
          message: `Hardcoded Supabase project URL "${match[0]}" found; prefer reading from environment variables.`
        })
      );
    }

    for (const match of text.matchAll(JWT_RE)) {
      const payload = decodeJwtPayload(match[0]);
      if (payload && payload.role === "anon") {
        const loc = collector.locate(relPath, match.index ?? 0);
        findings.push(
          new Finding({
            ruleId: "SEC-06",
            category: "secrets",
            severity: "warning",
            file: relPath,
            line: loc.line,
            column: loc.column,
            message: "Hardcoded Supabase anon JWT literal found in source code; read from NEXT_PUBLIC_SUPABASE_ANON_KEY / VITE_SUPABASE_ANON_KEY."
          })
        );
      }
    }
  }
}
