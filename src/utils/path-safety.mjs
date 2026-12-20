import fs from "node:fs";
import path from "node:path";
import { InvalidArgumentsError, UnsafeOutputCollisionError } from "../errors.mjs";
import { CATEGORIES } from "../models.mjs";

/**
 * Category aliases for user-friendly CLI filtering.
 * @type {Readonly<Record<string, keyof typeof CATEGORIES>>}
 */
const CATEGORY_ALIASES = Object.freeze({
  secrets: "secrets",
  secret: "secrets",
  "supabase-rls": "supabase-rls",
  supabase: "supabase-rls",
  rls: "supabase-rls",
  sql: "supabase-rls",
  "deploy-config": "deploy-config",
  deploy: "deploy-config",
  config: "deploy-config",
  "seo-llmo": "seo-llmo",
  seo: "seo-llmo",
  llmo: "seo-llmo",
  "jsx-a11y": "jsx-a11y",
  jsx: "jsx-a11y",
  hydration: "jsx-a11y",
  a11y: "jsx-a11y"
});

/**
 * Determine whether a target string is a remote HTTP(S) URL.
 * @param {string} target CLI target argument.
 * @returns {boolean}
 */
export function isRemoteUrl(target) {
  return /^https?:\/\//i.test(target.trim());
}

/**
 * Resolve a raw category token or alias to its canonical CategoryId.
 * @param {string} raw Category name or alias.
 * @returns {keyof typeof CATEGORIES}
 * @throws {InvalidArgumentsError} When the category name is unknown.
 */
export function normalizeCategory(raw) {
  const key = raw.trim().toLowerCase();
  const resolved = CATEGORY_ALIASES[key];
  if (!resolved) {
    const valid = Object.keys(CATEGORIES).join(", ");
    throw new InvalidArgumentsError(`Unknown category "${raw}". Expected one of: ${valid}.`);
  }
  return resolved;
}

/**
 * Resolve a path cleanly even if the final file does not yet exist on disk,
 * canonicalizing the deepest existing parent directory via fs.realpathSync.
 * @param {string} filePath Input path.
 * @returns {string}
 */
export function resolveCanonicalPath(filePath) {
  const abs = path.resolve(filePath);
  try {
    return fs.realpathSync.native ? fs.realpathSync.native(abs) : fs.realpathSync(abs);
  } catch {
    const parent = path.dirname(abs);
    if (parent === abs) {
      return abs;
    }
    return path.join(resolveCanonicalPath(parent), path.basename(abs));
  }
}

/**
 * Verify that writing a report to `outputPath` will never overwrite an audited
 * input file, symlinked audited file, or target root directory.
 * @param {string} outputPath Proposed report destination.
 * @param {Iterable<string>} auditedFiles Set/list of audited file paths.
 * @param {string|null} [targetRoot=null] Audited root directory path.
 * @throws {UnsafeOutputCollisionError}
 */
export function assertSafeOutputPath(outputPath, auditedFiles, targetRoot = null) {
  const outAbs = path.resolve(outputPath);
  const outReal = resolveCanonicalPath(outAbs);

  /** @type {fs.Stats|null} */
  let outStat = null;
  try {
    outStat = fs.statSync(outAbs);
  } catch {
    outStat = null;
  }

  if (outStat && outStat.isDirectory()) {
    throw new UnsafeOutputCollisionError(outputPath, outReal);
  }

  if (targetRoot) {
    const rootReal = resolveCanonicalPath(targetRoot);
    if (outReal === rootReal) {
      throw new UnsafeOutputCollisionError(outputPath, rootReal);
    }
  }

  for (const audited of auditedFiles) {
    const auditedReal = resolveCanonicalPath(audited);
    if (outReal === auditedReal) {
      throw new UnsafeOutputCollisionError(outputPath, audited);
    }
    if (outStat) {
      try {
        const auditedStat = fs.statSync(audited);
        if (outStat.dev === auditedStat.dev && outStat.ino === auditedStat.ino) {
          throw new UnsafeOutputCollisionError(outputPath, audited);
        }
      } catch (err) {
        if (err instanceof UnsafeOutputCollisionError) {
          throw err;
        }
      }
    }
  }
}
