import { existsSync, readFileSync } from "node:fs";
import { dirname, relative, resolve, sep } from "node:path";
import type { ScanOptions } from "@dotscope/core";
import { sanitizeTerminal } from "./format.js";
import { matchesIgnore, parseIgnoreFile } from "./ignore-patterns.js";

const IGNORE_NAME = ".dotscopeignore";

interface IgnoreFile {
  directory: string;
  patterns: ReturnType<typeof parseIgnoreFile>;
}

function readIgnoreFile(path: string, optional: boolean): IgnoreFile | undefined {
  try {
    return { directory: dirname(path), patterns: parseIgnoreFile(readFileSync(path, "utf8")) };
  } catch (err) {
    const code =
      err && typeof err === "object" && "code" in err
        ? String((err as { code?: unknown }).code)
        : "ERROR";
    if (optional && code === "ENOENT") return undefined;
    throw new Error(`could not read ignore file "${sanitizeTerminal(path)}" (${code})`);
  }
}

export function loadIgnore(
  cwd: string,
  files: readonly string[],
  explicitPath?: string
): NonNullable<ScanOptions["ignore"]> {
  const directories = new Map<string, IgnoreFile | undefined>();
  function discover(directory: string): IgnoreFile | undefined {
    if (directories.has(directory)) return directories.get(directory);
    const local = readIgnoreFile(resolve(directory, IGNORE_NAME), true);
    const parent = dirname(directory);
    const found = local ?? (
      parent !== directory && !existsSync(resolve(directory, ".git"))
        ? discover(parent)
        : undefined
    );
    directories.set(directory, found);
    return found;
  }

  const explicit = explicitPath !== undefined
    ? readIgnoreFile(resolve(cwd, explicitPath), false)
    : undefined;
  const byFile = new Map<string, { patterns: IgnoreFile["patterns"]; relativeFile: string }>();
  for (const file of files) {
    const absolute = resolve(cwd, file);
    const ignore = explicit ?? discover(dirname(absolute));
    if (ignore) {
      byFile.set(file, {
        patterns: ignore.patterns,
        relativeFile: relative(ignore.directory, absolute).split(sep).join("/"),
      });
    }
  }

  return (finding) => {
    const ignore = finding.file === undefined ? undefined : byFile.get(finding.file);
    return ignore !== undefined && matchesIgnore(finding, ignore.patterns, ignore.relativeFile);
  };
}
