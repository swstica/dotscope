import { isAbsolute, sep } from "node:path";
import { pathToFileURL } from "node:url";
import type { ScanReport, Severity } from "@dotscope/core";

const LEVELS: Record<Severity, "error" | "warning" | "note"> = {
  critical: "error",
  high: "error",
  medium: "warning",
  low: "note",
  info: "note",
};

function artifactUri(file: string): string {
  if (isAbsolute(file)) return pathToFileURL(file).href;
  return file.split(sep).map(encodeURIComponent).join("/");
}

export function formatSarif(report: ScanReport): string {
  const rules = new Map<string, { id: string; shortDescription: { text: string } }>();
  const results = report.findings.map((finding) => {
    if (!rules.has(finding.id)) {
      rules.set(finding.id, {
        id: finding.id,
        shortDescription: { text: `dotscope detection: ${finding.id}` },
      });
    }

    return {
      ruleId: finding.id,
      level: LEVELS[finding.severity],
      message: {
        text: finding.publicExposure
          ? "Credential exposed through a public environment variable. Value omitted."
          : `Detected ${finding.id}. Value omitted.`,
      },
      locations: finding.file ? [{
        physicalLocation: {
          artifactLocation: { uri: artifactUri(finding.file) },
          region: { startLine: finding.line },
        },
      }] : undefined,
    };
  });

  return JSON.stringify({
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [{
      tool: { driver: { name: "dotscope", version: report.version, rules: [...rules.values()] } },
      results,
    }],
  }, null, 2) + "\n";
}
