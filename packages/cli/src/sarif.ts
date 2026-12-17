import { isAbsolute, sep } from "node:path";
import { pathToFileURL } from "node:url";
import type { Finding, ScanReport, Severity } from "@dotscope/core";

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

function twilioPair(finding: Finding): { sidLine: number; tokenLine: number } | undefined {
  if (finding.id !== "twilio-auth-token") return;
  for (const note of finding.notes ?? []) {
    // The scanner records paired lines in credential role order, not file order.
    const match = /^Paired credentials found on lines ([1-9]\d*) and ([1-9]\d*)\.$/.exec(note);
    if (match) return { sidLine: Number(match[1]), tokenLine: Number(match[2]) };
  }
}

function physicalLocation(uri: string, startLine: number) {
  return { artifactLocation: { uri }, region: { startLine } };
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

    const { live } = finding;
    const uri = finding.file ? artifactUri(finding.file) : undefined;
    const pair = twilioPair(finding);
    return {
      ruleId: finding.id,
      level: LEVELS[finding.severity],
      message: {
        text: finding.publicExposure
          ? "Credential exposed through a public environment variable. Value omitted."
          : `Detected ${finding.id}. Value omitted.`,
      },
      locations: finding.locations ? finding.locations.flatMap(({ file, line, variable }) =>
        file === undefined ? [] : [{
          physicalLocation: physicalLocation(artifactUri(file), line),
          message: { text: variable },
        }]
      ) : uri ? [{
        physicalLocation: physicalLocation(uri, pair?.tokenLine ?? finding.line),
      }] : undefined,
      relatedLocations: !finding.locations && uri && pair ? [{
        id: 1,
        physicalLocation: physicalLocation(uri, pair.sidLine),
        message: { text: "Paired Twilio Account SID." },
      }] : undefined,
      properties: live === undefined ? undefined : {
        liveVerification: live.status,
        liveScopeAvailability: live.scopeAvailability,
        liveScopeLimitation: live.scopeAvailability === "unavailable" ? live.scopeNote : undefined,
      },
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
