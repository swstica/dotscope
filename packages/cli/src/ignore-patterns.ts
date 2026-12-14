import { posix } from "node:path";
import type { Finding } from "@dotscope/core";
import { minimatch } from "minimatch";

interface IgnorePattern {
  readonly ruleId?: string;
  readonly glob: string;
}

const globOptions = {
  platform: "linux",
  nonegate: true,
  windowsPathsNoEscape: true,
} as const;

export function parseIgnoreFile(content: string): IgnorePattern[] {
  const patterns: IgnorePattern[] = [];
  for (const line of content.split(/\r?\n/)) {
    const pattern = line.split("#", 1)[0]!.trim();
    if (!pattern) continue;

    const colon = pattern.indexOf(":");
    if (colon === -1) {
      patterns.push({ glob: pattern });
    } else {
      const ruleId = pattern.slice(0, colon).trim();
      const glob = pattern.slice(colon + 1).trim();
      if (ruleId && glob) patterns.push({ ruleId, glob });
    }
  }
  return patterns;
}

export function matchesIgnore(
  finding: Pick<Finding, "id" | "variables">,
  patterns: readonly IgnorePattern[],
  relativeFile?: string
): boolean {
  const variableGlobs: string[] = [];
  for (const { ruleId, glob } of patterns) {
    if (!ruleId && (glob.startsWith(".") || glob.includes("/"))) {
      if (
        relativeFile !== undefined &&
        !posix.isAbsolute(relativeFile) &&
        !relativeFile.startsWith("../") &&
        minimatch(
          glob.includes("/") ? relativeFile : posix.basename(relativeFile),
          glob.replace(/^\.\//, ""),
          {
            ...globOptions,
            nocase: process.platform === "darwin" || process.platform === "win32",
            nocaseMagicOnly: true,
            dot: true,
          }
        )
      ) {
        return true;
      }
    } else if (!ruleId || ruleId === finding.id) {
      variableGlobs.push(glob);
    }
  }
  return (
    finding.variables.length > 0 &&
    finding.variables.every((variable) =>
      variableGlobs.some((glob) => minimatch(variable, glob, {
        ...globOptions,
        nocase: false,
      }))
    )
  );
}
