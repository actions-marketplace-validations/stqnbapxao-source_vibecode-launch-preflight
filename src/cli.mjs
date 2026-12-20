import fs from "node:fs";
import path from "node:path";
import { InvalidArgumentsError, PreflightError } from "./errors.mjs";
import { PreflightAuditor, TOOL_VERSION } from "./preflight-auditor.mjs";
import { ReportRenderer } from "./report-renderer.mjs";

const VALID_FORMATS = new Set(["text", "json", "markdown"]);

const HELP_TEXT = `vibecode-launch-preflight v${TOOL_VERSION}
Zero-dependency 30-point launch preflight auditor for Next.js, Vite, React, Lovable, Bolt, and Supabase repos ($0 offline).

USAGE:
  vibecode-launch-preflight [target] [options]
  vibecode-launch-preflight --checklist [--format text|json|markdown]

OPTIONS:
  --format <text|json|markdown>  Output format (default: text)
  --json                         Alias for --format json
  --markdown, --md               Alias for --format markdown
  -o, --output <path>            Write report to file (guarded against overwriting audited files)
  --fail-on <any|error|none>     Exit 1 trigger policy (default: any)
  --only <categories>            Comma-separated categories to run: secrets,supabase-rls,deploy-config,seo-llmo,jsx-a11y
  --skip <categories>            Comma-separated categories to skip
  --checklist                    Print the 30-point launch preflight checklist and exit 0
  -v, --version                  Print version and exit 0
  -h, --help                     Print help and exit 0

EXIT CODES:
  0  Clean (0 findings, or --fail-on none, or --fail-on error with 0 errors)
  1  Preflight findings detected according to --fail-on policy
  2  Invalid CLI options, missing target directory, remote URL passed offline, or unsafe --output collision
`;

/**
 * CLI command controller parsing arguments, running PreflightAuditor,
 * rendering reports, and writing outputs safely.
 */
export class PreflightCommand {
  /**
   * @param {object} [deps] Optional injectable streams and services for testing.
   * @param {PreflightAuditor} [deps.auditor] Auditor instance.
   * @param {ReportRenderer} [deps.renderer] Renderer instance.
   * @param {{ write: (chunk: string) => void }} [deps.stdout] Output stream.
   * @param {{ write: (chunk: string) => void }} [deps.stderr] Error stream.
   */
  constructor(deps = {}) {
    /** @type {PreflightAuditor} */
    this.auditor = deps.auditor ?? new PreflightAuditor();
    /** @type {ReportRenderer} */
    this.renderer = deps.renderer ?? new ReportRenderer();
    this.stdout = deps.stdout ?? process.stdout;
    this.stderr = deps.stderr ?? process.stderr;
  }

  /**
   * Parse CLI arguments into structured options.
   * @param {string[]} argv Raw argument vector (without node and script path).
   * @returns {Record<string, any>}
   */
  parseArgs(argv) {
    /** @type {{ target: string|null, format: "text"|"json"|"markdown", output: string|null, failOn: "any"|"error"|"none", only: string[], skip: string[], checklist: boolean, help: boolean, version: boolean }} */
    const opts = {
      target: null,
      format: "text",
      output: null,
      failOn: "any",
      only: [],
      skip: [],
      checklist: false,
      help: false,
      version: false
    };

    /** @type {string[]} */
    const positional = [];

    for (let i = 0; i < argv.length; i += 1) {
      const arg = argv[i];

      if (arg === "-h" || arg === "--help") {
        opts.help = true;
      } else if (arg === "-v" || arg === "--version") {
        opts.version = true;
      } else if (arg === "--checklist") {
        opts.checklist = true;
      } else if (arg === "--json") {
        opts.format = "json";
      } else if (arg === "--markdown" || arg === "--md") {
        opts.format = "markdown";
      } else if (arg === "--format" || arg.startsWith("--format=")) {
        const val = arg.includes("=") ? arg.slice("--format=".length) : argv[++i];
        if (!val || !VALID_FORMATS.has(val)) {
          throw new InvalidArgumentsError(`Invalid --format "${val ?? ""}". Expected text, json, or markdown.`);
        }
        opts.format = /** @type {"text"|"json"|"markdown"} */ (val);
      } else if (arg === "-o" || arg === "--output" || arg.startsWith("--output=")) {
        const val = arg.startsWith("--output=") ? arg.slice("--output=".length) : argv[++i];
        if (!val) {
          throw new InvalidArgumentsError("Missing file path after --output.");
        }
        opts.output = val;
      } else if (arg === "--fail-on" || arg.startsWith("--fail-on=")) {
        const val = arg.includes("=") ? arg.slice("--fail-on=".length) : argv[++i];
        if (!val) {
          throw new InvalidArgumentsError("Missing value after --fail-on (expected any, error, or none).");
        }
        opts.failOn = /** @type {"any"|"error"|"none"} */ (val);
      } else if (arg === "--only" || arg.startsWith("--only=")) {
        const val = arg.includes("=") ? arg.slice("--only=".length) : argv[++i];
        if (!val) throw new InvalidArgumentsError("Missing category list after --only.");
        opts.only.push(...val.split(",").map((s) => s.trim()).filter(Boolean));
      } else if (arg === "--skip" || arg.startsWith("--skip=")) {
        const val = arg.includes("=") ? arg.slice("--skip=".length) : argv[++i];
        if (!val) throw new InvalidArgumentsError("Missing category list after --skip.");
        opts.skip.push(...val.split(",").map((s) => s.trim()).filter(Boolean));
      } else if (arg.startsWith("-")) {
        throw new InvalidArgumentsError(`Unknown option "${arg}". Run with --help to inspect valid flags.`);
      } else {
        positional.push(arg);
      }
    }

    if (positional[0] === "checklist" && positional.length === 1 && !fs.existsSync("checklist")) {
      opts.checklist = true;
    } else if (positional[0] === "audit" && positional.length >= 2 && !fs.existsSync("audit")) {
      positional.shift();
    }

    if (positional.length > 1) {
      throw new InvalidArgumentsError(`Unexpected extra positional argument "${positional[1]}". Provide a single target path.`);
    }

    opts.target = positional[0] ?? ".";
    return opts;
  }

  /**
   * Execute the CLI command and return the POSIX exit code (0, 1, or 2).
   * @param {string[]} argv Argument list without node/script path.
   * @returns {number}
   */
  run(argv) {
    /** @type {"text"|"json"|"markdown"} */
    let requestedFormat = argv.includes("--json")
      ? "json"
      : argv.some((a, idx) => (a === "--format" && argv[idx + 1] === "json") || a === "--format=json")
        ? "json"
        : "text";

    try {
      const opts = this.parseArgs(argv);
      requestedFormat = opts.format;

      if (opts.help) {
        this.stdout.write(HELP_TEXT);
        return 0;
      }

      if (opts.version) {
        this.stdout.write(`${TOOL_VERSION}\n`);
        return 0;
      }

      if (opts.checklist) {
        const activeCategories =
          opts.only.length > 0 || opts.skip.length > 0 ? this.auditor.resolveCategories(opts.only, opts.skip) : null;
        const rendered = this.renderer.renderChecklist(opts.format, activeCategories);
        if (opts.output) {
          this.#writeOutputFile(opts.output, rendered);
        } else {
          this.stdout.write(`${rendered}\n`);
        }
        return 0;
      }

      const result = this.auditor.audit(opts.target, {
        only: opts.only,
        skip: opts.skip,
        failOn: opts.failOn,
        output: opts.output
      });

      const rendered = this.renderer.renderAudit(result, opts.format);
      if (opts.output) {
        this.#writeOutputFile(opts.output, rendered);
      } else {
        this.stdout.write(`${rendered}\n`);
      }

      return result.exit_code;
    } catch (err) {
      if (err instanceof PreflightError) {
        const rendered = this.renderer.renderError(err, requestedFormat);
        if (requestedFormat === "json") {
          this.stdout.write(`${rendered}\n`);
        } else {
          this.stderr.write(`${rendered}\n`);
        }
        return err.exitCode;
      }

      const unexpected = err instanceof Error ? err.message : String(err);
      if (requestedFormat === "json") {
        this.stdout.write(
          `${JSON.stringify({ ok: false, exit_code: 2, error: { code: "INTERNAL_ERROR", message: unexpected, local_workaround_viable: false } }, null, 2)}\n`
        );
      } else {
        this.stderr.write(`Error [INTERNAL_ERROR]: ${unexpected}\n`);
      }
      return 2;
    }
  }

  /**
   * Write rendered report content to disk, creating parent directories if needed.
   * @param {string} outputPath Destination path.
   * @param {string} content Rendered report text.
   */
  #writeOutputFile(outputPath, content) {
    const abs = path.resolve(outputPath);
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, `${content}\n`, "utf8");
  }
}
