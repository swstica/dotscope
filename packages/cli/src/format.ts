import type { Finding, ScanReport, Severity } from "@dotscope/core";

export interface FormatOptions {
  color: boolean;
  live?: boolean;
}

const ANSI = {
  reset: "\x1b[0m",
  bold: "\x1b[1m",
  dim: "\x1b[2m",
  red: "\x1b[31m",
  yellow: "\x1b[33m",
  cyan: "\x1b[36m",
  green: "\x1b[32m",
  magenta: "\x1b[35m",
  bgRed: "\x1b[41m\x1b[37m",
};

function paint(text: string, code: string, color: boolean): string {
  return color ? `${code}${text}${ANSI.reset}` : text;
}

/**
 * Strip ANSI escape sequences and ASCII/C1 control characters from untrusted scan data
 * before rendering to a terminal.
 */
export function sanitizeTerminal(input: string): string {
  return input
    .replace(/\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)/g, "")
    .replace(/\x1b\[[0-9;?]*[ -/]*[@-~]/g, "")
    .replace(/[\x00-\x1f\x7f-\x9f]/g, " ");
}

function formatSeverityBadge(severity: Severity, color: boolean): string {
  const label = severity.toUpperCase().padEnd(8);
  if (!color) return label;
  switch (severity) {
    case "critical":
      return `${ANSI.bold}${ANSI.bgRed} ${severity.toUpperCase()} ${ANSI.reset}`;
    case "high":
      return `${ANSI.bold}${ANSI.red}${label}${ANSI.reset}`;
    case "medium":
      return `${ANSI.bold}${ANSI.yellow}${label}${ANSI.reset}`;
    case "low":
      return `${ANSI.cyan}${label}${ANSI.reset}`;
    case "info":
      return `${ANSI.dim}${label}${ANSI.reset}`;
  }
}

function truncate(str: string, max: number): string {
  if (str.length <= max) return str;
  return `${str.slice(0, max - 1)}…`;
}

function renderSummaryTable(findings: readonly Finding[], color: boolean): string {
  const headers = ["SEVERITY", "VARIABLE", "PROVIDER", "VALUE", "CONF", "EXPOSURE"];
  const rows = findings.map((f) => [
    f.severity.toUpperCase(),
    truncate(sanitizeTerminal(f.variable), 34),
    truncate(sanitizeTerminal(f.provider), 18),
    truncate(sanitizeTerminal(f.redactedValue), 28),
    f.confidence,
    f.publicExposure
      ? `PUBLIC (${sanitizeTerminal(f.publicPrefix ?? "")}*)`
      : f.secretClass === "publishable"
        ? "publishable"
        : "server",
  ]);

  const widths = headers.map((h, col) =>
    Math.max(h.length, ...rows.map((r) => (r[col] ?? "").length))
  );

  const headerLine = headers
    .map((h, col) => h.padEnd(widths[col]!))
    .join("  ");
  const separator = widths.map((w) => "-".repeat(w)).join("  ");

  const lines = [
    paint(headerLine, ANSI.bold, color),
    paint(separator, ANSI.dim, color),
  ];

  for (let i = 0; i < findings.length; i++) {
    const f = findings[i]!;
    const r = rows[i]!;
    const sevCell = color
      ? formatSeverityBadge(f.severity, true).padEnd(widths[0]! + (f.severity === "critical" ? 16 : 13))
      : r[0]!.padEnd(widths[0]!);
    const rest = r
      .slice(1)
      .map((cell, idx) => {
        const padded = cell.padEnd(widths[idx + 1]!);
        if (idx === 4 && f.publicExposure) {
          return paint(padded, `${ANSI.bold}${ANSI.red}`, color);
        }
        return padded;
      })
      .join("  ");
    lines.push(`${sevCell}  ${rest}`);
  }

  return lines.join("\n");
}

function renderFindingDetail(f: Finding, index: number, color: boolean): string {
  const location = f.file ? `${sanitizeTerminal(f.file)}:${f.line}` : `line ${f.line}`;
  const title = `${index + 1}. [${f.severity.toUpperCase()}] ${sanitizeTerminal(f.variable)} — ${sanitizeTerminal(f.provider)} ${sanitizeTerminal(f.keyType)}`;
  const value = `Value: ${sanitizeTerminal(f.redactedValue)}  |  Confidence: ${f.confidence}`;
  const lines: string[] = [
    paint(title, ANSI.bold, color),
    ...(f.locations ? [
      `   ${value}`,
      "   Locations:",
      ...f.locations.map(({ file, line, variable }) =>
        `     ${file ? `${sanitizeTerminal(file)}:${line}` : `line ${line}`}  ${sanitizeTerminal(variable)}`
      ),
    ] : [`   Location:  ${location}  |  ${value}`]),
    `   Impact:    ${sanitizeTerminal(f.impact)}`,
    `   Safe scope: ${sanitizeTerminal(f.smallestSafeScope)}`,
  ];

  const liveStatus = f.live?.status === "verified" ? "verified" : "not verified";
  const liveNote = f.live && `Live ${liveStatus}: ${f.live.summary}`;
  for (const note of f.notes ?? []) {
    if (note !== liveNote) lines.push(`   Note:      ${sanitizeTerminal(note)}`);
  }
  if (f.live) {
    lines.push(`   Live:      ${liveStatus}: ${sanitizeTerminal(f.live.summary)}`);
    if (f.live.scopeNote && !f.live.summary.includes(f.live.scopeNote)) {
      lines.push(`   Scopes:    ${sanitizeTerminal(f.live.scopeNote)}`);
    }
  }

  if (f.fixSteps.length > 0) {
    lines.push("   Fix:");
    f.fixSteps.forEach((step, idx) => {
      lines.push(`     ${idx + 1}. ${sanitizeTerminal(step)}`);
    });
  }

  if (f.createKeyUrl || f.revokeKeyUrl) {
    const links: string[] = [];
    if (f.createKeyUrl) links.push(`Create: ${sanitizeTerminal(f.createKeyUrl)}`);
    if (f.revokeKeyUrl && f.revokeKeyUrl !== f.createKeyUrl) {
      links.push(`Revoke: ${sanitizeTerminal(f.revokeKeyUrl)}`);
    }
    lines.push(`   Links:     ${links.join("  |  ")}`);
  }

  return lines.join("\n");
}

export function formatTable(report: ScanReport, options: FormatOptions): string {
  const { color } = options;
  const out: string[] = [];

  out.push(
    paint(
      options.live
        ? `dotscope v${report.version} — .env secret impact report (live checks enabled)`
        : `dotscope v${report.version} — offline .env secret impact report (zero network calls)`,
      ANSI.bold,
      color
    )
  );

  const fileList =
    report.files.length > 0
      ? report.files.map((f) => sanitizeTerminal(f)).join(", ")
      : "(stdin)";
  const { counts, totalEntries, totalFindings, suppressedFindings, publicExposures } = report.summary;
  out.push(`Files: ${fileList} (${totalEntries} variable${totalEntries === 1 ? "" : "s"} parsed)`);
  out.push(`Suppressed findings: ${suppressedFindings}`);

  if (report.warnings.length > 0) {
    out.push("");
    out.push(paint("Parser warnings:", ANSI.yellow, color));
    for (const w of report.warnings) {
      out.push(`  line ${w.line}: ${sanitizeTerminal(w.message)}`);
    }
  }

  if (totalFindings === 0) {
    out.push("");
    out.push(paint(
      suppressedFindings > 0 ? "No unsuppressed findings." : "No secrets or exposure issues found.",
      ANSI.green,
      color
    ));
    return out.join("\n") + "\n";
  }

  const countParts = (["critical", "high", "medium", "low", "info"] as const)
    .filter((s) => counts[s] > 0)
    .map((s) => `${counts[s]} ${s}`);

  out.push(
    `Findings: ${totalFindings} (${countParts.join(", ")})${
      publicExposures > 0 ? ` — ${publicExposures} browser-exposed` : ""
    }`
  );
  out.push("");
  out.push(renderSummaryTable(report.findings, color));
  out.push("");
  out.push(paint("Details & smallest safe scopes:", ANSI.bold, color));

  report.findings.forEach((f, idx) => {
    out.push("");
    out.push(renderFindingDetail(f, idx, color));
  });

  return out.join("\n") + "\n";
}

export function formatJson(report: ScanReport): string {
  return JSON.stringify(report, null, 2) + "\n";
}
