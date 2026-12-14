import { readdirSync, readFileSync, statSync } from "node:fs";
import { basename, relative, resolve } from "node:path";
import { parseArgs } from "node:util";
import {
  CORE_VERSION,
  SEVERITY_ORDER,
  scanFiles,
  shouldFail,
  type Finding,
  type ScanFileInput,
  type ScanOptions,
  type Severity,
} from "@dotscope/core";
import { formatJson, formatTable, sanitizeTerminal } from "./format.js";
import { loadIgnore } from "./ignore.js";
import { verifyFindings } from "./live.js";
import { formatSarif } from "./sarif.js";

export interface CliIO {
  cwd?: string;
  stdout?: (text: string) => void;
  stderr?: (text: string) => void;
  isTTY?: boolean;
  nowMs?: number;
  scannedAt?: string;
}

const HELP_TEXT = `dotscope v${CORE_VERSION} — .env secret impact checker (offline by default)

Usage:
  dotscope [options] [files...]

Arguments:
  files                 One or more .env files to inspect.
                        Defaults to .env* files in the current directory
                        (skipping .env.example, .env.sample, .env.template).

Options:
  --format <format>     Output format: table, json, sarif (default: table)
  --json                Alias for --format json when --format is not set
  --live                Opt in to read-only scope checks with supported providers
  --fail-on <severity>  Exit with code 1 if any finding is >= severity
                        Values: info, low, medium, high, critical, none (default: high)
  --ignore-file <path>  Use this file instead of discovering .dotscopeignore
  --no-ignore           Disable all finding suppressions
  --no-color            Disable ANSI colors in table output
  -v, --version         Print version and exit
  -h, --help            Show this help message

Exit codes:
  0  No findings at or above --fail-on threshold
  1  One or more findings at or above --fail-on threshold
  2  CLI usage error or unreadable file
`;

const IGNORED_TEMPLATE_NAMES = new Set([
  ".env.example",
  ".env.sample",
  ".env.template",
  ".env.dist",
]);

function discoverEnvFiles(cwd: string): string[] {
  const entries = readdirSync(cwd);
  const matched = entries
    .filter((name) => {
      if (name !== ".env" && !name.startsWith(".env.")) return false;
      if (IGNORED_TEMPLATE_NAMES.has(name.toLowerCase())) return false;
      try {
        return statSync(resolve(cwd, name)).isFile();
      } catch {
        return false;
      }
    })
    .sort();
  return matched;
}

function parseFailOn(value: string): Severity | "none" | null {
  const normalized = value.toLowerCase();
  if (normalized === "none") return "none";
  if ((SEVERITY_ORDER as readonly string[]).includes(normalized)) {
    return normalized as Severity;
  }
  return null;
}

export function runCli(argv: readonly string[], io: CliIO = {}): number | Promise<number> {
  const cwd = io.cwd ?? process.cwd();
  const stdout = io.stdout ?? ((s: string) => process.stdout.write(s));
  const stderr = io.stderr ?? ((s: string) => process.stderr.write(s));
  const isTTY = io.isTTY ?? Boolean(process.stdout.isTTY);

  let parsed;
  try {
    parsed = parseArgs({
      args: [...argv],
      allowPositionals: true,
      options: {
        format: { type: "string" },
        json: { type: "boolean", default: false },
        live: { type: "boolean", default: false },
        "fail-on": { type: "string", default: "high" },
        "ignore-file": { type: "string" },
        "no-ignore": { type: "boolean", default: false },
        "no-color": { type: "boolean", default: false },
        color: { type: "boolean", default: true },
        help: { type: "boolean", short: "h", default: false },
        version: { type: "boolean", short: "v", default: false },
      },
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    stderr(`dotscope: ${msg}\nRun 'dotscope --help' for usage.\n`);
    return 2;
  }

  if (parsed.values.help) {
    stdout(HELP_TEXT);
    return 0;
  }

  if (parsed.values.version) {
    stdout(`${CORE_VERSION}\n`);
    return 0;
  }

  const format = parsed.values.format ?? (parsed.values.json ? "json" : "table");
  if (format !== "table" && format !== "json" && format !== "sarif") {
    stderr(`dotscope: invalid --format value "${sanitizeTerminal(format)}". Expected one of: table, json, sarif.\n`);
    return 2;
  }

  const failOn = parseFailOn(parsed.values["fail-on"]);
  if (!failOn) {
    stderr(
      `dotscope: invalid --fail-on value "${parsed.values["fail-on"]}". Expected one of: info, low, medium, high, critical, none.\n`
    );
    return 2;
  }

  const requestedFiles =
    parsed.positionals.length > 0 ? parsed.positionals : discoverEnvFiles(cwd);

  if (requestedFiles.length === 0) {
    stderr(
      `dotscope: no .env files found in ${cwd}. Pass a file path explicitly (e.g. dotscope .env.local).\n`
    );
    return 2;
  }

  const inputs: (ScanFileInput & { file: string })[] = [];
  for (const fileArg of requestedFiles) {
    const absPath = resolve(cwd, fileArg);
    try {
      const content = readFileSync(absPath, "utf8");
      const displayPath = relative(cwd, absPath) || basename(absPath);
      inputs.push({ file: displayPath, content });
    } catch (err) {
      const code =
        err && typeof err === "object" && "code" in err
          ? String((err as { code?: unknown }).code)
          : "ERROR";
      stderr(`dotscope: could not read "${fileArg}" (${code})\n`);
      return 2;
    }
  }

  let ignore: ScanOptions["ignore"];
  if (!parsed.values["no-ignore"]) {
    try {
      ignore = loadIgnore(cwd, inputs.map(({ file }) => file), parsed.values["ignore-file"]);
    } catch (err) {
      stderr(`dotscope: ${err instanceof Error ? err.message : String(err)}\n`);
      return 2;
    }
  }

  const report = scanFiles(inputs, {
    ignore,
    nowMs: io.nowMs,
    scannedAt: io.scannedAt,
  });
  const { live, color, "no-color": noColor } = parsed.values;
  const exitCode = failOn !== "none" && shouldFail(report, failOn) ? 1 : 0;

  function finish(verifiedByFinding?: ReadonlyMap<Finding, boolean>): number {
    if (format === "sarif") {
      for (const warning of report.warnings) {
        stderr(`dotscope: line ${warning.line}: ${sanitizeTerminal(warning.message)}\n`);
      }
      stdout(formatSarif(report, verifiedByFinding));
    } else if (format === "json") {
      stdout(formatJson(report));
    } else {
      const useColor =
        isTTY &&
        !noColor &&
        color &&
        process.env["NO_COLOR"] === undefined;
      stdout(formatTable(report, { color: useColor, live }));
    }
    return exitCode;
  }

  return live ? verifyFindings(report, inputs, stderr).then(finish) : finish();
}
