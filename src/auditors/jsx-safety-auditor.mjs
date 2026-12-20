import path from "node:path";
import { Finding } from "../models.mjs";

/**
 * Strip JS/TS/JSX comments (`//...` and `/*...* /`) preserving line offsets and string literals.
 * @param {string} code JS/TS/JSX source.
 * @returns {string}
 */
function stripJsCommentsPreservingOffsets(code) {
  const out = [];
  let i = 0;
  let quote = null;

  while (i < code.length) {
    const ch = code[i];
    const next = code[i + 1] ?? "";

    if (quote) {
      out.push(ch);
      if (ch === "\\" && i + 1 < code.length) {
        out.push(code[i + 1]);
        i += 2;
        continue;
      }
      if (ch === quote) {
        quote = null;
      }
      i += 1;
      continue;
    }

    if (ch === "'" || ch === '"' || ch === "`") {
      quote = ch;
      out.push(ch);
      i += 1;
      continue;
    }

    if (ch === "/" && next === "/") {
      while (i < code.length && code[i] !== "\n") {
        out.push(" ");
        i += 1;
      }
      continue;
    }

    if (ch === "/" && next === "*") {
      out.push(" ", " ");
      i += 2;
      while (i < code.length && !(code[i] === "*" && code[i + 1] === "/")) {
        out.push(code[i] === "\n" ? "\n" : " ");
        i += 1;
      }
      if (i < code.length) {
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
 * Strip HTML comments (`<!-- ... -->`) preserving line offsets.
 * @param {string} html HTML content.
 * @returns {string}
 */
function stripHtmlCommentsPreservingOffsets(html) {
  return html.replace(/<!--[\s\S]*?-->/g, (block) => block.replace(/[^\n]/g, " "));
}

/**
 * Scan from the `<` of an HTML/JSX opening tag to its matching `>`, respecting
 * quoted strings and JSX `{...}` expressions (so arrow functions `=>` inside props are safe).
 * @param {string} source File text.
 * @param {number} ltIndex Index of `<`.
 * @returns {{ tagText: string, endIndex: number, selfClosing: boolean } | null}
 */
function readOpeningTag(source, ltIndex) {
  let i = ltIndex + 1;
  let quote = null;
  let braceDepth = 0;

  while (i < source.length) {
    const ch = source[i];
    if (quote) {
      if (ch === "\\" && i + 1 < source.length) {
        i += 2;
        continue;
      }
      if (ch === quote) quote = null;
      i += 1;
      continue;
    }
    if (ch === "'" || ch === '"' || ch === "`") {
      quote = ch;
      i += 1;
      continue;
    }
    if (ch === "{") {
      braceDepth += 1;
      i += 1;
      continue;
    }
    if (ch === "}") {
      braceDepth = Math.max(0, braceDepth - 1);
      i += 1;
      continue;
    }
    if (ch === ">" && braceDepth === 0) {
      const tagText = source.slice(ltIndex, i + 1);
      const selfClosing = /\/\s*>$/.test(tagText);
      return { tagText, endIndex: i, selfClosing };
    }
    i += 1;
  }
  return null;
}

/**
 * Compute brace-protected ranges in JS/TS/JSX where browser globals & nondeterminism are safe
 * (useEffect, useLayoutEffect, event handlers, typeof window !== "undefined", handle* functions).
 * @param {string} code Comment-stripped JS/TS/JSX code.
 * @returns {Array<[number, number]>} List of safe [start, end] index ranges.
 */
function computeSafeRuntimeRanges(code) {
  /** @type {Array<[number, number]>} */
  const ranges = [];

  const addBraceBlockFrom = (searchFrom) => {
    const braceOpen = code.indexOf("{", searchFrom);
    if (braceOpen === -1 || braceOpen - searchFrom > 160) return;
    let depth = 0;
    let quote = null;
    for (let i = braceOpen; i < code.length; i += 1) {
      const ch = code[i];
      if (quote) {
        if (ch === "\\") {
          i += 1;
          continue;
        }
        if (ch === quote) quote = null;
        continue;
      }
      if (ch === "'" || ch === '"' || ch === "`") {
        quote = ch;
        continue;
      }
      if (ch === "{") depth += 1;
      else if (ch === "}") {
        depth -= 1;
        if (depth === 0) {
          ranges.push([braceOpen, i]);
          return;
        }
      }
    }
  };

  // Hooks & event callbacks: useEffect(...), useLayoutEffect(...), onClick={...}, handleClick = ...
  const safeStartPatterns = [
    /\b(?:useEffect|useLayoutEffect)\s*\(/g,
    /\bon(?:Click|Change|Submit|KeyDown|KeyUp|KeyPress|Focus|Blur|MouseEnter|MouseLeave|PointerDown)\s*=\s*\{/g,
    /\b(?:const|let|function)\s+handle[A-Z0-9_]\w*\s*(?:=\s*(?:async\s*)?\(|[(<])/g,
    /\bif\s*\(\s*typeof\s+(?:window|document|localStorage|sessionStorage)\s*!==\s*["']undefined["'](?:\s*&&[^)]*)?\)/g
  ];

  for (const re of safeStartPatterns) {
    for (const m of code.matchAll(re)) {
      addBraceBlockFrom(m.index ?? 0);
    }
  }

  // Also treat explicit early return guard `if (typeof window === "undefined") return ...;` as guarding rest of line/function
  for (const m of code.matchAll(/\bif\s*\(\s*typeof\s+(?:window|document)\s*===\s*["']undefined["']\s*\)\s*(?:\{[^}]*\breturn\b[^}]*\}|\breturn\b[^;]*;)/g)) {
    const guardEnd = (m.index ?? 0) + m[0].length;
    // Find closing brace of enclosing function block
    let depth = 1;
    let i = guardEnd;
    while (i < code.length && depth > 0) {
      if (code[i] === "{") depth += 1;
      else if (code[i] === "}") depth -= 1;
      i += 1;
    }
    ranges.push([guardEnd, i]);
  }

  // Ternary / short-circuit expression guard on same line: typeof window !== "undefined" ? ... : ...
  for (const m of code.matchAll(/typeof\s+(?:window|document|localStorage|sessionStorage)\s*!==\s*["']undefined["'][^\n;]*(?:;|\n|$)/g)) {
    ranges.push([m.index ?? 0, (m.index ?? 0) + m[0].length]);
  }

  return ranges;
}

/**
 * Determine whether index falls inside any safe runtime range.
 * @param {number} idx Character index.
 * @param {Array<[number, number]>} ranges Safe ranges.
 * @returns {boolean}
 */
function isInRanges(idx, ranges) {
  return ranges.some(([start, end]) => idx >= start && idx <= end);
}

/**
 * Strip nested icon/SVG elements and whitespace from `<button>...</button>` inner HTML/JSX
 * to check whether visible or `sr-only` text remains.
 * @param {string} inner Inner content of <button>...</button>.
 * @returns {{ hasTextOrExpression: boolean, looksLikeIconOnly: boolean }}
 */
function inspectButtonInner(inner) {
  const looksLikeIconOnly = /<(?:svg|[A-Z][A-Za-z0-9_.]*|i)\b/.test(inner) || inner.trim() === "";
  let stripped = inner
    .replace(/\{\/\*[\s\S]*?\*\/\}/g, "")
    .replace(/<!--[\s\S]*?-->/g, "")
    .replace(/<svg\b[\s\S]*?<\/svg>/gi, "")
    .replace(/<i\b[^>]*>[\s\S]*?<\/i>/gi, "")
    .replace(/<[A-Z][A-Za-z0-9_.]*\b[^>]*\/>/g, "")
    .replace(/<[A-Z][A-Za-z0-9_.]*\b[^>]*>[\s\S]*?<\/[A-Z][A-Za-z0-9_.]*>/g, "")
    .replace(/<\/?[a-z][^>]*>/gi, " ");
  const text = stripped.replace(/\s+/g, " ").trim();
  return {
    hasTextOrExpression: text.length > 0,
    looksLikeIconOnly
  };
}

/**
 * Audits JSX/TSX/HTML UI files for SSR hydration mismatches (unguarded browser globals,
 * Date.now()/Math.random() in render) and accessibility traps (img alt/dimensions,
 * clickable divs/spans, icon-only buttons without aria-label).
 */
export class JsxSafetyAuditor {
  /**
   * Run all 6 JSX/HTML hydration and accessibility checks (JSX-01..JSX-06).
   * @param {import("../utils/file-collector.mjs").RepoFileCollector} collector Repository collector.
   * @returns {Finding[]}
   */
  audit(collector) {
    /** @type {Finding[]} */
    const findings = [];

    const uiFiles = collector.filterFiles((relPath) => {
      if (/^(?:app|src\/app|pages|src\/pages)\/api\//.test(relPath)) return false;
      if (/^(?:tests|test|__tests__)\//.test(relPath)) return false;
      if (/\.(?:test|spec)\.[jt]sx?$/.test(relPath)) return false;
      const ext = path.posix.extname(relPath).toLowerCase();
      if (ext === ".tsx" || ext === ".jsx" || ext === ".html" || ext === ".htm") {
        return true;
      }
      if ((ext === ".ts" || ext === ".js" || ext === ".mjs") && /^(?:app|src\/app|pages|src\/pages|components|src\/components|src\/routes)\//.test(relPath)) {
        return true;
      }
      return false;
    });

    for (const relPath of uiFiles) {
      const raw = collector.readText(relPath);
      if (!raw) continue;

      const isHtml = /\.html?$/i.test(relPath);
      if (!isHtml && /["']use server["']/.test(raw.slice(0, 300))) {
        continue;
      }

      const cleaned = isHtml ? stripHtmlCommentsPreservingOffsets(raw) : stripJsCommentsPreservingOffsets(raw);

      if (!isHtml) {
        this.#auditHydrationTraps(collector, relPath, cleaned, findings);
      }

      this.#auditImages(collector, relPath, cleaned, findings);
      this.#auditClickableContainers(collector, relPath, cleaned, findings);
      this.#auditIconButtons(collector, relPath, cleaned, findings);
    }

    return findings;
  }

  /**
   * Detect JSX-01 (unguarded window/localStorage/sessionStorage/document)
   * and JSX-02 (Date.now()/Math.random() in render path).
   */
  #auditHydrationTraps(collector, relPath, code, findings) {
    const safeRanges = computeSafeRuntimeRanges(code);

    const browserGlobalRe = /\b(window|localStorage|sessionStorage|document)\.(?!prototype\b)[A-Za-z_$][\w$]*/g;
    for (const match of code.matchAll(browserGlobalRe)) {
      const idx = match.index ?? 0;
      const prefix = code.slice(Math.max(0, idx - 25), idx);
      if (/\btypeof\s+$/.test(prefix) || /\.\s*$/.test(prefix)) continue;
      if (isInRanges(idx, safeRanges)) continue;

      const loc = collector.locate(relPath, idx);
      findings.push(
        new Finding({
          ruleId: "JSX-01",
          category: "jsx-a11y",
          severity: "error",
          file: relPath,
          line: loc.line,
          column: loc.column,
          message: `Unguarded "${match[1]}." access in render path causes SSR/hydration mismatch.`
        })
      );
    }

    const nondeterministicRe = /\b(Date\.now|Math\.random)\s*\(/g;
    for (const match of code.matchAll(nondeterministicRe)) {
      const idx = match.index ?? 0;
      if (isInRanges(idx, safeRanges)) continue;

      const loc = collector.locate(relPath, idx);
      findings.push(
        new Finding({
          ruleId: "JSX-02",
          category: "jsx-a11y",
          severity: "error",
          file: relPath,
          line: loc.line,
          column: loc.column,
          message: `Nondeterministic "${match[1]}()" called in render path causes React hydration mismatch.`
        })
      );
    }
  }

  /**
   * Audit <img> elements for missing alt (JSX-03) and missing width/height (JSX-04).
   */
  #auditImages(collector, relPath, source, findings) {
    const imgRe = /<img\b/gi;
    for (const match of source.matchAll(imgRe)) {
      const start = match.index ?? 0;
      const tag = readOpeningTag(source, start);
      if (!tag) continue;
      const loc = collector.locate(relPath, start);

      if (!/\balt\s*=/i.test(tag.tagText)) {
        findings.push(
          new Finding({
            ruleId: "JSX-03",
            category: "jsx-a11y",
            severity: "warning",
            file: relPath,
            line: loc.line,
            column: loc.column,
            message: "<img> element is missing an explicit alt attribute."
          })
        );
      }

      const hasWidth = /\bwidth\s*=/i.test(tag.tagText);
      const hasHeight = /\bheight\s*=/i.test(tag.tagText);
      if (!hasWidth || !hasHeight) {
        findings.push(
          new Finding({
            ruleId: "JSX-04",
            category: "jsx-a11y",
            severity: "warning",
            file: relPath,
            line: loc.line,
            column: loc.column,
            message: "<img> element is missing explicit width and height attributes (CLS layout shift risk)."
          })
        );
      }
    }
  }

  /**
   * Audit clickable <div onClick> and <span onClick> elements for keyboard semantics (JSX-05).
   */
  #auditClickableContainers(collector, relPath, source, findings) {
    const containerRe = /<(div|span)\b/gi;
    for (const match of source.matchAll(containerRe)) {
      const start = match.index ?? 0;
      const tag = readOpeningTag(source, start);
      if (!tag) continue;
      if (!/\bonClick\s*=/i.test(tag.tagText)) continue;

      const hasRole = /\brole\s*=/i.test(tag.tagText);
      const hasTabIndex = /\btabIndex\s*=/i.test(tag.tagText);
      const hasKeyHandler = /\bonKey(?:Down|Up|Press)\s*=/i.test(tag.tagText);
      if (!hasRole || !hasTabIndex || !hasKeyHandler) {
        const missing = [
          !hasRole ? "role" : null,
          !hasTabIndex ? "tabIndex" : null,
          !hasKeyHandler ? "onKeyDown" : null
        ].filter(Boolean);
        const loc = collector.locate(relPath, start);
        findings.push(
          new Finding({
            ruleId: "JSX-05",
            category: "jsx-a11y",
            severity: "warning",
            file: relPath,
            line: loc.line,
            column: loc.column,
            message: `Clickable <${match[1]} onClick> is missing keyboard accessibility attributes (${missing.join(", ")}).`
          })
        );
      }
    }
  }

  /**
   * Audit icon-only <button> elements lacking aria-label / aria-labelledby / title (JSX-06).
   */
  #auditIconButtons(collector, relPath, source, findings) {
    const btnRe = /<button\b/gi;
    for (const match of source.matchAll(btnRe)) {
      const start = match.index ?? 0;
      const openTag = readOpeningTag(source, start);
      if (!openTag) continue;

      const hasAccessibleProp = /\b(?:aria-label|aria-labelledby|title)\s*=/i.test(openTag.tagText);
      if (hasAccessibleProp) continue;

      const loc = collector.locate(relPath, start);
      if (openTag.selfClosing) {
        findings.push(
          new Finding({
            ruleId: "JSX-06",
            category: "jsx-a11y",
            severity: "warning",
            file: relPath,
            line: loc.line,
            column: loc.column,
            message: "Self-closing <button /> is missing an accessible label (aria-label / aria-labelledby)."
          })
        );
        continue;
      }

      const closeIdx = source.indexOf("</button>", openTag.endIndex + 1);
      if (closeIdx === -1) continue;
      const inner = source.slice(openTag.endIndex + 1, closeIdx);
      const { hasTextOrExpression, looksLikeIconOnly } = inspectButtonInner(inner);
      if (!hasTextOrExpression && looksLikeIconOnly) {
        findings.push(
          new Finding({
            ruleId: "JSX-06",
            category: "jsx-a11y",
            severity: "warning",
            file: relPath,
            line: loc.line,
            column: loc.column,
            message: "Icon-only <button> is missing an accessible label (add aria-label, title, or sr-only text)."
          })
        );
      }
    }
  }
}
