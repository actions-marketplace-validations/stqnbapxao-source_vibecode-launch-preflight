import fs from "node:fs";
import path from "node:path";
import { TargetNotFoundError } from "../errors.mjs";
import { resolveCanonicalPath } from "./path-safety.mjs";

const IGNORED_DIRS = new Set([
  "node_modules",
  ".git",
  ".next",
  ".nuxt",
  ".svelte-kit",
  ".turbo",
  ".vercel",
  ".netlify",
  "coverage",
  ".cache"
]);

const TEXT_EXTENSIONS = new Set([
  ".js",
  ".mjs",
  ".cjs",
  ".ts",
  ".tsx",
  ".jsx",
  ".json",
  ".jsonc",
  ".sql",
  ".html",
  ".htm",
  ".xml",
  ".txt",
  ".md",
  ".toml",
  ".yaml",
  ".yml",
  ".css",
  ".scss",
  ".env",
  ".map"
]);

const SPECIAL_TEXT_FILENAMES = new Set([
  "_redirects",
  "_headers",
  ".gitignore",
  ".env",
  ".env.local",
  ".env.production",
  ".env.development",
  ".env.staging",
  ".env.example",
  ".env.sample",
  ".env.template"
]);

/**
 * Compute 1-based line and column offsets for a string index.
 */
export class LineIndex {
  /**
   * @param {string} content Full file text.
   */
  constructor(content) {
    /** @type {number[]} */
    this.lineStarts = [0];
    for (let i = 0; i < content.length; i += 1) {
      if (content.charCodeAt(i) === 10) {
        this.lineStarts.push(i + 1);
      }
    }
  }

  /**
   * Convert a 0-based character offset to 1-based { line, column }.
   * @param {number} index Character offset in content.
   * @returns {{ line: number, column: number }}
   */
  locate(index) {
    const safeIdx = Math.max(0, index);
    let lo = 0;
    let hi = this.lineStarts.length - 1;
    while (lo <= hi) {
      const mid = (lo + hi) >> 1;
      if (this.lineStarts[mid] <= safeIdx) {
        lo = mid + 1;
      } else {
        hi = mid - 1;
      }
    }
    const lineIdx = Math.max(0, hi);
    return {
      line: lineIdx + 1,
      column: safeIdx - this.lineStarts[lineIdx] + 1
    };
  }
}

/**
 * Walks a local repository directory, indexes relevant source/config/asset files,
 * caches UTF-8 contents, and records canonical audited paths for overwrite safety.
 */
export class RepoFileCollector {
  /**
   * @param {string} targetDir Repository root directory.
   */
  constructor(targetDir) {
    /** @type {string} */
    this.rootDir = resolveCanonicalPath(targetDir);
    /** @type {string[]} */
    this.allRelFiles = [];
    /** @type {Map<string, string>} */
    this.textCache = new Map();
    /** @type {Map<string, LineIndex>} */
    this.lineIndexCache = new Map();
    /** @type {Set<string>} */
    this.auditedRealPaths = new Set();

    this.#validateAndWalk();
  }

  /**
   * Validate target directory and walk files recursively.
   */
  #validateAndWalk() {
    let stat;
    try {
      stat = fs.statSync(this.rootDir);
    } catch {
      throw new TargetNotFoundError(this.rootDir);
    }
    if (!stat.isDirectory()) {
      throw new TargetNotFoundError(this.rootDir, `Target "${this.rootDir}" is not a directory.`);
    }

    /** @type {string[]} */
    const stack = [""];
    while (stack.length > 0) {
      const relDir = stack.pop();
      const absDir = relDir ? path.join(this.rootDir, relDir) : this.rootDir;
      const entries = fs.readdirSync(absDir, { withFileTypes: true });
      entries.sort((a, b) => a.name.localeCompare(b.name));

      for (const entry of entries) {
        const relEntry = relDir ? `${relDir}/${entry.name}` : entry.name;
        const absEntry = path.join(this.rootDir, relEntry);

        if (entry.isSymbolicLink()) {
          // Skip directory symlinks to prevent traversal cycles; allow regular file symlinks inside repo.
          try {
            const targetStat = fs.statSync(absEntry);
            if (targetStat.isDirectory()) continue;
          } catch {
            continue;
          }
        }

        if (entry.isDirectory()) {
          if (IGNORED_DIRS.has(entry.name)) {
            continue;
          }
          stack.push(relEntry);
          continue;
        }

        if (entry.isFile() || entry.isSymbolicLink()) {
          this.allRelFiles.push(relEntry);
        }
      }
    }
    this.allRelFiles.sort();
  }

  /**
   * Resolve a repository-relative path to an absolute canonical path on disk.
   * @param {string} relPath Relative path using forward slashes.
   * @returns {string}
   */
  absPath(relPath) {
    return path.join(this.rootDir, ...relPath.split("/"));
  }

  /**
   * Record a file as audited so `--output` overwrite checks protect it.
   * @param {string} relPath Relative file path.
   */
  markAudited(relPath) {
    const abs = this.absPath(relPath);
    try {
      this.auditedRealPaths.add(resolveCanonicalPath(abs));
    } catch {
      this.auditedRealPaths.add(abs);
    }
  }

  /**
   * Check whether a relative file exists in the collected repository tree.
   * @param {string} relPath Relative path.
   * @returns {boolean}
   */
  hasFile(relPath) {
    return this.allRelFiles.includes(relPath);
  }

  /**
   * Return relative paths matching a predicate, excluding build output dirs unless requested.
   * @param {(relPath: string) => boolean} predicate Filter predicate.
   * @param {object} [options] Query options.
   * @param {boolean} [options.includeBuildOutput=false] Include dist/build/out directories.
   * @returns {string[]}
   */
  filterFiles(predicate, options = {}) {
    const includeBuildOutput = options.includeBuildOutput ?? false;
    return this.allRelFiles.filter((relPath) => {
      if (!includeBuildOutput && /^(?:dist|build|out)\//.test(relPath)) {
        return false;
      }
      return predicate(relPath);
    });
  }

  /**
   * Determine if a relative file should be treated as a readable text file.
   * @param {string} relPath Relative path.
   * @returns {boolean}
   */
  isTextFile(relPath) {
    const base = path.posix.basename(relPath);
    if (SPECIAL_TEXT_FILENAMES.has(base) || base.startsWith(".env")) {
      return true;
    }
    const ext = path.posix.extname(base).toLowerCase();
    return TEXT_EXTENSIONS.has(ext);
  }

  /**
   * Read and cache UTF-8 file text while recording it in audited files.
   * @param {string} relPath Relative file path.
   * @returns {string|null} File text or null if unreadable/binary/oversized.
   */
  readText(relPath) {
    if (this.textCache.has(relPath)) {
      return this.textCache.get(relPath) ?? null;
    }
    const abs = this.absPath(relPath);
    this.markAudited(relPath);
    try {
      const stat = fs.statSync(abs);
      if (!stat.isFile() || stat.size > 2 * 1024 * 1024) {
        return null;
      }
      const buf = fs.readFileSync(abs);
      // Reject buffers with NUL bytes indicating binary content
      if (buf.includes(0)) {
        return null;
      }
      const text = buf.toString("utf8");
      this.textCache.set(relPath, text);
      return text;
    } catch {
      return null;
    }
  }

  /**
   * Locate 1-based line and column for an index within `relPath`.
   * @param {string} relPath Relative file path.
   * @param {number} index 0-based string index.
   * @returns {{ line: number, column: number }}
   */
  locate(relPath, index) {
    let idx = this.lineIndexCache.get(relPath);
    if (!idx) {
      const text = this.readText(relPath) ?? "";
      idx = new LineIndex(text);
      this.lineIndexCache.set(relPath, idx);
    }
    return idx.locate(index);
  }

  /**
   * Parse package.json safely if present at repo root.
   * @returns {Record<string, any>|null}
   */
  readPackageJson() {
    if (!this.hasFile("package.json")) {
      return null;
    }
    const raw = this.readText("package.json");
    if (!raw) return null;
    try {
      return JSON.parse(raw);
    } catch {
      return null;
    }
  }
}
