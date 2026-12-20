import path from "node:path";
import { Finding } from "../models.mjs";

const IGNORED_SQL_SCHEMAS = new Set(["auth", "storage", "extensions", "realtime", "vault", "supabase_functions", "pg_catalog", "information_schema"]);

/**
 * Replace SQL comments (`-- ...` and `/* ... * /`) with spaces while preserving newlines
 * so character indices remain aligned with original line/column offsets.
 * @param {string} sql Raw SQL file text.
 * @returns {string}
 */
function stripSqlCommentsPreservingOffsets(sql) {
  const out = [];
  let i = 0;
  let inSingleQuote = false;
  while (i < sql.length) {
    const ch = sql[i];
    const next = sql[i + 1] ?? "";

    if (inSingleQuote) {
      out.push(ch);
      if (ch === "'" && next === "'") {
        out.push(next);
        i += 2;
        continue;
      }
      if (ch === "'") {
        inSingleQuote = false;
      }
      i += 1;
      continue;
    }

    if (ch === "'") {
      inSingleQuote = true;
      out.push(ch);
      i += 1;
      continue;
    }

    if (ch === "-" && next === "-") {
      while (i < sql.length && sql[i] !== "\n") {
        out.push(" ");
        i += 1;
      }
      continue;
    }

    if (ch === "/" && next === "*") {
      out.push(" ", " ");
      i += 2;
      while (i < sql.length && !(sql[i] === "*" && sql[i + 1] === "/")) {
        out.push(sql[i] === "\n" ? "\n" : " ");
        i += 1;
      }
      if (i < sql.length) {
        out.push(" ", " ");
        i += 2;
      }
      continue;
    }

    out.push(ch);
    i += 1;
  }
  return out.join("");
}

/**
 * Normalize a SQL table identifier to `{ schema, table, full }` (defaulting schema to `public`).
 * @param {string} rawIdent Raw SQL table identifier.
 * @returns {{ schema: string, table: string, full: string }}
 */
function normalizeTableIdent(rawIdent) {
  const cleaned = rawIdent.replace(/["`\s]/g, "").toLowerCase();
  const parts = cleaned.split(".");
  if (parts.length >= 2) {
    return { schema: parts[0], table: parts[1], full: `${parts[0]}.${parts[1]}` };
  }
  return { schema: "public", table: parts[0], full: `public.${parts[0]}` };
}

/**
 * Split a comma-separated column list cleanly.
 * @param {string} colsRaw Raw column list inside CREATE INDEX (...).
 * @returns {string[]}
 */
function extractIndexColumns(colsRaw) {
  return colsRaw
    .split(",")
    .map((part) => part.trim().split(/\s+/)[0]?.replace(/["`()]/g, "").toLowerCase())
    .filter(Boolean);
}

/**
 * Extract balanced parenthesized body starting at `openParenIdx`.
 * @param {string} sql SQL text.
 * @param {number} openParenIdx Index of `(`.
 * @returns {{ content: string, endIndex: number } | null}
 */
function readBalancedParens(sql, openParenIdx) {
  if (sql[openParenIdx] !== "(") return null;
  let depth = 0;
  let inSingle = false;
  for (let i = openParenIdx; i < sql.length; i += 1) {
    const ch = sql[i];
    if (inSingle) {
      if (ch === "'" && sql[i + 1] === "'") {
        i += 1;
      } else if (ch === "'") {
        inSingle = false;
      }
      continue;
    }
    if (ch === "'") {
      inSingle = true;
      continue;
    }
    if (ch === "(") depth += 1;
    else if (ch === ")") {
      depth -= 1;
      if (depth === 0) {
        return { content: sql.slice(openParenIdx + 1, i), endIndex: i };
      }
    }
  }
  return null;
}

/**
 * Determine whether a SQL predicate expression simplifies to `true` or `1=1`.
 * @param {string|null} expr SQL boolean expression.
 * @returns {boolean}
 */
function isAlwaysTrueExpression(expr) {
  if (!expr) return false;
  let normalized = expr.trim().toLowerCase();
  while (normalized.startsWith("(") && normalized.endsWith(")")) {
    normalized = normalized.slice(1, -1).trim();
  }
  normalized = normalized.replace(/\s+/g, " ");
  return normalized === "true" || normalized === "1 = 1" || normalized === "1=1";
}

/**
 * Audits Supabase/Postgres SQL migrations and schema files for RLS, policy hygiene,
 * SECURITY DEFINER search_path pinning, and auth.uid() column indexes.
 */
export class SupabaseRlsAuditor {
  /**
   * Run all 6 Supabase SQL & RLS checks (RLS-01..RLS-06).
   * @param {import("../utils/file-collector.mjs").RepoFileCollector} collector Repository collector.
   * @returns {Finding[]}
   */
  audit(collector) {
    const sqlFiles = collector.filterFiles((relPath) => path.posix.extname(relPath).toLowerCase() === ".sql");
    if (sqlFiles.length === 0) {
      return [];
    }

    /** @type {Map<string, { file: string, line: number, column: number, pkCols: Set<string> }>} */
    const publicTables = new Map();
    /** @type {Map<string, { file: string, line: number, column: number }>} */
    const rlsEnabledTables = new Map();
    /** @type {Map<string, number>} */
    const policyCountByTable = new Map();
    /** @type {Map<string, Set<string>>} */
    const indexedColsByTable = new Map();
    /** @type {Array<{ tableFull: string, col: string, file: string, line: number, column: number }>} */
    const rlsUidColumns = [];
    /** @type {Finding[]} */
    const findings = [];

    for (const relPath of sqlFiles) {
      const raw = collector.readText(relPath);
      if (!raw) continue;
      const sql = stripSqlCommentsPreservingOffsets(raw);

      this.#collectTablesAndIndexes(collector, relPath, sql, publicTables, rlsEnabledTables, indexedColsByTable);
      this.#auditPolicies(collector, relPath, sql, policyCountByTable, rlsUidColumns, findings);
      this.#auditSecurityDefinerFunctions(collector, relPath, sql, findings);
      this.#auditBroadGrants(collector, relPath, sql, findings);
    }

    // RLS-01: CREATE TABLE in public schema missing ENABLE ROW LEVEL SECURITY
    for (const [tableFull, meta] of publicTables.entries()) {
      if (!rlsEnabledTables.has(tableFull)) {
        findings.push(
          new Finding({
            ruleId: "RLS-01",
            category: "supabase-rls",
            severity: "error",
            file: meta.file,
            line: meta.line,
            column: meta.column,
            message: `Table "${tableFull}" does not enable Row Level Security (missing ALTER TABLE ${tableFull} ENABLE ROW LEVEL SECURITY).`
          })
        );
      }
    }

    // RLS-02: Table with RLS enabled has zero CREATE POLICY statements
    for (const [tableFull, meta] of rlsEnabledTables.entries()) {
      const count = policyCountByTable.get(tableFull) ?? 0;
      if (count === 0) {
        findings.push(
          new Finding({
            ruleId: "RLS-02",
            category: "supabase-rls",
            severity: "error",
            file: meta.file,
            line: meta.line,
            column: meta.column,
            message: `Table "${tableFull}" enables RLS but defines zero CREATE POLICY statements.`
          })
        );
      }
    }

    // RLS-05: Columns compared to auth.uid() in policies missing an index
    const seenUnindexed = new Set();
    for (const ref of rlsUidColumns) {
      const tableMeta = publicTables.get(ref.tableFull);
      const pkCols = tableMeta?.pkCols ?? new Set();
      const idxCols = indexedColsByTable.get(ref.tableFull) ?? new Set();
      if (!pkCols.has(ref.col) && !idxCols.has(ref.col)) {
        const key = `${ref.tableFull}:${ref.col}`;
        if (seenUnindexed.has(key)) continue;
        seenUnindexed.add(key);
        findings.push(
          new Finding({
            ruleId: "RLS-05",
            category: "supabase-rls",
            severity: "warning",
            file: ref.file,
            line: ref.line,
            column: ref.column,
            message: `RLS policy compares "${ref.col}" to auth.uid() on "${ref.tableFull}" without an index.`,
            remediation: `Add CREATE INDEX idx_${ref.tableFull.replace("public.", "")}_${ref.col} ON ${ref.tableFull} (${ref.col});`
          })
        );
      }
    }

    return findings;
  }

  /**
   * Collect CREATE TABLE, ALTER TABLE ENABLE RLS, and CREATE INDEX definitions.
   */
  #collectTablesAndIndexes(collector, relPath, sql, publicTables, rlsEnabledTables, indexedColsByTable) {
    const createTableRe = /\bCREATE\s+(?:TEMP(?:ORARY)?\s+|UNLOGGED\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([A-Za-z0-9_".]+)/gi;
    for (const match of sql.matchAll(createTableRe)) {
      if (/\bCREATE\s+TEMP(?:ORARY)?\s+TABLE\b/i.test(match[0])) continue;
      const ident = normalizeTableIdent(match[1]);
      if (IGNORED_SQL_SCHEMAS.has(ident.schema)) continue;
      if (ident.schema !== "public") continue;

      const loc = collector.locate(relPath, match.index ?? 0);
      const pkCols = new Set();

      // Inspect CREATE TABLE (...) body for PRIMARY KEY columns
      const afterIdx = (match.index ?? 0) + match[0].length;
      const parenPos = sql.indexOf("(", afterIdx);
      if (parenPos !== -1 && sql.slice(afterIdx, parenPos).trim() === "") {
        const block = readBalancedParens(sql, parenPos);
        if (block) {
          for (const pkMatch of block.content.matchAll(/^\s*"?([A-Za-z0-9_]+)"?\s+[^,\n]*\bPRIMARY\s+KEY\b/gim)) {
            pkCols.add(pkMatch[1].toLowerCase());
          }
          for (const tblPk of block.content.matchAll(/\bPRIMARY\s+KEY\s*\(([^)]+)\)/gi)) {
            for (const c of extractIndexColumns(tblPk[1])) {
              pkCols.add(c);
            }
          }
        }
      }

      if (!publicTables.has(ident.full)) {
        publicTables.set(ident.full, { file: relPath, line: loc.line, column: loc.column, pkCols });
      }
    }

    const alterRlsRe = /\bALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?([A-Za-z0-9_".]+)\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY\b/gi;
    for (const match of sql.matchAll(alterRlsRe)) {
      const ident = normalizeTableIdent(match[1]);
      if (IGNORED_SQL_SCHEMAS.has(ident.schema)) continue;
      const loc = collector.locate(relPath, match.index ?? 0);
      rlsEnabledTables.set(ident.full, { file: relPath, line: loc.line, column: loc.column });
    }

    const createIndexRe =
      /\bCREATE\s+(?:UNIQUE\s+)?INDEX\s+(?:CONCURRENTLY\s+)?(?:IF\s+NOT\s+EXISTS\s+)?[A-Za-z0-9_".]+\s+ON\s+(?:ONLY\s+)?([A-Za-z0-9_".]+)(?:\s+USING\s+[A-Za-z0-9_]+)?\s*\(([^)]+)\)/gi;
    for (const match of sql.matchAll(createIndexRe)) {
      const ident = normalizeTableIdent(match[1]);
      if (!indexedColsByTable.has(ident.full)) {
        indexedColsByTable.set(ident.full, new Set());
      }
      const cols = indexedColsByTable.get(ident.full);
      for (const col of extractIndexColumns(match[2])) {
        cols.add(col);
      }
    }
  }

  /**
   * Audit CREATE POLICY statements for RLS-03, RLS-05 (collection), and RLS-06.
   */
  #auditPolicies(collector, relPath, sql, policyCountByTable, rlsUidColumns, findings) {
    const policyStartRe = /\bCREATE\s+POLICY\s+("[^"]+"|[A-Za-z0-9_]+)\s+ON\s+([A-Za-z0-9_".]+)/gi;
    for (const match of sql.matchAll(policyStartRe)) {
      const startIdx = match.index ?? 0;
      const semiIdx = sql.indexOf(";", startIdx);
      const stmt = semiIdx !== -1 ? sql.slice(startIdx, semiIdx + 1) : sql.slice(startIdx);
      const policyName = match[1].replace(/"/g, "");
      const ident = normalizeTableIdent(match[2]);
      const loc = collector.locate(relPath, startIdx);

      policyCountByTable.set(ident.full, (policyCountByTable.get(ident.full) ?? 0) + 1);

      const forMatch = /\bFOR\s+(ALL|SELECT|INSERT|UPDATE|DELETE)\b/i.exec(stmt);
      const command = (forMatch?.[1] ?? "ALL").toUpperCase();

      const toMatch = /\bTO\s+([A-Za-z0-9_,\s"]+?)(?=\s+(?:USING|WITH\s+CHECK)\b|;|$)/i.exec(stmt);
      const roles = toMatch
        ? toMatch[1]
            .split(",")
            .map((r) => r.trim().replace(/"/g, "").toLowerCase())
            .filter(Boolean)
        : ["public"];

      const onlyServiceRole = roles.length > 0 && roles.every((r) => r === "service_role");

      const usingExpr = this.#extractClauseExpr(stmt, /\bUSING\s*\(/i);
      const checkExpr = this.#extractClauseExpr(stmt, /\bWITH\s+CHECK\s*\(/i);

      if (!onlyServiceRole) {
        if (isAlwaysTrueExpression(usingExpr) || isAlwaysTrueExpression(checkExpr)) {
          const isWriteOrAll = command !== "SELECT" || isAlwaysTrueExpression(checkExpr);
          findings.push(
            new Finding({
              ruleId: "RLS-03",
              category: "supabase-rls",
              severity: isWriteOrAll ? "error" : "warning",
              file: relPath,
              line: loc.line,
              column: loc.column,
              message: `Permissive RLS policy "${policyName}" (${command} TO ${roles.join(", ")}) on "${ident.full}" uses constant true predicate.`
            })
          );
        }
      }

      const fullPredicate = `${usingExpr ?? ""} ${checkExpr ?? ""}`;
      if (/\bauth\.(?:uid|jwt)\s*\(/i.test(fullPredicate)) {
        // Collect columns compared against auth.uid() for RLS-05
        const colLeftRe = /(?:[A-Za-z0-9_"]+\.)?"?([A-Za-z0-9_]+)"?\s*=\s*(?:\(\s*SELECT\s+)?auth\.uid\s*\(\s*\)\s*\)?/gi;
        const colRightRe = /(?:\(\s*SELECT\s+)?auth\.uid\s*\(\s*\)\s*\)?\s*=\s*(?:[A-Za-z0-9_"]+\.)?"?([A-Za-z0-9_]+)"?/gi;
        for (const cm of fullPredicate.matchAll(colLeftRe)) {
          rlsUidColumns.push({ tableFull: ident.full, col: cm[1].toLowerCase(), file: relPath, line: loc.line, column: loc.column });
        }
        for (const cm of fullPredicate.matchAll(colRightRe)) {
          rlsUidColumns.push({ tableFull: ident.full, col: cm[1].toLowerCase(), file: relPath, line: loc.line, column: loc.column });
        }

        // RLS-06: verify auth.uid()/auth.jwt() is wrapped in (SELECT auth.uid())
        const strippedSelectAuth = fullPredicate.replace(/\(\s*SELECT\s+auth\.(?:uid|jwt)\s*\(\s*\)\s*\)/gi, "");
        if (/\bauth\.(?:uid|jwt)\s*\(\s*\)/i.test(strippedSelectAuth)) {
          findings.push(
            new Finding({
              ruleId: "RLS-06",
              category: "supabase-rls",
              severity: "warning",
              file: relPath,
              line: loc.line,
              column: loc.column,
              message: `RLS policy "${policyName}" on "${ident.full}" calls bare auth.uid()/auth.jwt() instead of (SELECT auth.uid()), causing per-row re-evaluation.`
            })
          );
        }
      }
    }
  }

  /**
   * Extract balanced parenthesized expression after a USING( or WITH CHECK( clause.
   * @param {string} stmt Policy statement text.
   * @param {RegExp} keywordRe Clause matcher ending at `(`.
   * @returns {string|null}
   */
  #extractClauseExpr(stmt, keywordRe) {
    const match = keywordRe.exec(stmt);
    if (!match) return null;
    const parenIdx = match.index + match[0].length - 1;
    const block = readBalancedParens(stmt, parenIdx);
    return block ? block.content : null;
  }

  /**
   * Audit SECURITY DEFINER functions for RLS-04 (missing SET search_path).
   */
  #auditSecurityDefinerFunctions(collector, relPath, sql, findings) {
    const fnRe = /\bCREATE\s+(?:OR\s+REPLACE\s+)?FUNCTION\s+([A-Za-z0-9_".]+)\s*\(/gi;
    for (const match of sql.matchAll(fnRe)) {
      const startIdx = match.index ?? 0;
      const fnName = match[1].replace(/"/g, "");
      const bodyDelimMatch = /\bAS\s+\$[A-Za-z0-9_]*\$|\bBEGIN\b/i.exec(sql.slice(startIdx));
      const header = bodyDelimMatch
        ? sql.slice(startIdx, startIdx + bodyDelimMatch.index)
        : sql.slice(startIdx, Math.min(sql.length, startIdx + 600));

      if (/\bSECURITY\s+DEFINER\b/i.test(header) && !/\bSET\s+search_path\b/i.test(header)) {
        const loc = collector.locate(relPath, startIdx);
        findings.push(
          new Finding({
            ruleId: "RLS-04",
            category: "supabase-rls",
            severity: "error",
            file: relPath,
            line: loc.line,
            column: loc.column,
            message: `SECURITY DEFINER function "${fnName}" is missing explicit "SET search_path = ''".`
          })
        );
      }
    }
  }

  /**
   * Audit overbroad GRANT ALL privileges to anon or PUBLIC for RLS-06.
   */
  #auditBroadGrants(collector, relPath, sql, findings) {
    const grantRe = /\bGRANT\s+ALL(?:\s+PRIVILEGES)?\s+ON\s+(?:TABLE\s+|ALL\s+TABLES\s+IN\s+SCHEMA\s+)?([A-Za-z0-9_".]+)\s+TO\s+(anon|public)\b/gi;
    for (const match of sql.matchAll(grantRe)) {
      const loc = collector.locate(relPath, match.index ?? 0);
      findings.push(
        new Finding({
          ruleId: "RLS-06",
          category: "supabase-rls",
          severity: "warning",
          file: relPath,
          line: loc.line,
          column: loc.column,
          message: `Overbroad GRANT ALL on "${match[1]}" to "${match[2]}"; grant minimal required privileges instead.`
        })
      );
    }
  }
}
