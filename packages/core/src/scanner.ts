import { analyzeConnectionString } from "./analyzers/connectionString.js";
import { analyzeHeuristic } from "./analyzers/heuristic.js";
import { analyzeJwt, decodeJwt } from "./analyzers/jwt.js";
import { applyPublicPrefixCheck } from "./analyzers/publicPrefix.js";
import { parseEnv } from "./parser.js";
import { redactSecret } from "./redact.js";
import { PROVIDER_RULES } from "./rules/providers.js";
import {
  SEVERITY_RANK,
  type EnvEntry,
  type Finding,
  type ParseWarning,
  type ProviderRule,
  type ScanFileInput,
  type ScanOptions,
  type ScanReport,
  type ScanSummary,
  type Severity,
} from "./types.js";

export const CORE_VERSION = "0.1.0";

const UPSTASH_REST_URLS = new Map([
  ["upstash-redis-rest-token", /^https:\/\/(?!qstash[.-])[a-z0-9-]+(?<!-vector)(?:\.redis)?\.upstash\.io\/?$/i],
  ["upstash-qstash-token", /^https:\/\/qstash(?:-[a-z0-9-]+)?\.upstash\.io\/?$/i],
  ["upstash-vector-rest-token", /^https:\/\/[a-z0-9-]+(?:-vector|\.vector)\.upstash\.io\/?$/i],
]);

function matchProviderRule(entry: EnvEntry): ProviderRule | null {
  const trimmed = entry.value.trim();
  if (trimmed.length === 0) return null;

  for (const rule of PROVIDER_RULES) {
    if (rule.keyNamePattern && !rule.keyNamePattern.test(entry.key)) {
      continue;
    }
    if (!rule.pattern.test(trimmed)) {
      continue;
    }
    if (rule.validator && !rule.validator(trimmed, entry.key)) {
      continue;
    }
    return rule;
  }
  return null;
}

function findUpstashRestUrl(
  rule: ProviderRule,
  token: EnvEntry,
  entries: readonly EnvEntry[]
): EnvEntry | undefined {
  const urlPattern = UPSTASH_REST_URLS.get(rule.id);
  if (!urlPattern) return undefined;
  const urlKey = token.key.replace(/_(?:READ_?ONLY_)?TOKEN$/i, "_URL");
  if (urlKey === token.key) return undefined;
  const candidates = entries.filter((entry) => entry.key === urlKey);
  const url = candidates.length === 1 ? candidates[0] : undefined;
  return url && urlPattern.test(url.value.trim()) ? url : undefined;
}

function findingFromRule(
  rule: ProviderRule,
  entry: EnvEntry,
  nowMs: number,
  file?: string,
  restUrl?: EnvEntry
): Finding {
  const notes: string[] = [];
  if (!rule.scopeReadableOffline) {
    notes.push("Exact scopes cannot be read offline; verify permissions in the provider dashboard.");
  }
  if (restUrl) {
    notes.push(`Paired with Upstash REST URL on line ${restUrl.line}.`);
  }
  const expired = rule.id === "lemonsqueezy-api-key" && decodeJwt(entry.value, nowMs)?.isExpired;
  const severity = expired ? "low" : rule.severity;
  if (expired) {
    notes.push("JWT appears expired based on its exp claim.");
  }
  return {
    id: rule.id,
    variable: restUrl ? `${restUrl.key} + ${entry.key}` : entry.key,
    variables: restUrl ? [restUrl.key, entry.key] : [entry.key],
    file,
    line: entry.line,
    redactedValue: redactSecret(entry.value),
    provider: rule.provider,
    keyType: rule.keyType,
    severity,
    baseSeverity: severity,
    confidence: rule.confidence,
    secretClass: rule.secretClass,
    publicExposure: false,
    impact: expired ? "The JWT expiration has passed; this key should no longer authorize requests." : rule.impact,
    smallestSafeScope: rule.smallestSafeScope,
    fixSteps: [...rule.fixSteps],
    createKeyUrl: rule.createKeyUrl,
    revokeKeyUrl: rule.revokeKeyUrl,
    docUrl: rule.docUrl,
    lastVerified: rule.lastVerified,
    notes: notes.length > 0 ? notes : undefined,
  };
}

interface TaggedFinding {
  finding: Finding;
  secretVariables?: string[];
  pairGroup?: "aws" | "twilio";
  pairRole?: "id" | "secret";
}

interface MergedFinding {
  finding: Finding;
  secretVariables: string[];
}

function mergePairedFindings(items: TaggedFinding[]): MergedFinding[] {
  const consumed = new Set<number>();
  const merged: MergedFinding[] = [];

  for (let i = 0; i < items.length; i++) {
    if (consumed.has(i)) continue;
    const current = items[i]!;

    if (current.pairGroup && current.pairRole) {
      const wantedRole = current.pairRole === "id" ? "secret" : "id";
      const partnerIdx = items.findIndex(
        (other, idx) =>
          idx !== i &&
          !consumed.has(idx) &&
          other.pairGroup === current.pairGroup &&
          other.pairRole === wantedRole &&
          other.finding.file === current.finding.file
      );

      if (partnerIdx !== -1) {
        consumed.add(i);
        consumed.add(partnerIdx);
        const partner = items[partnerIdx]!;
        const idItem = current.pairRole === "id" ? current : partner;
        const secretItem = current.pairRole === "secret" ? current : partner;

        const higherSeverity =
          SEVERITY_RANK[idItem.finding.severity] >= SEVERITY_RANK[secretItem.finding.severity]
            ? idItem.finding.severity
            : secretItem.finding.severity;

        const base =
          idItem.pairGroup === "twilio" && idItem.finding.id === "twilio-account-sid"
            ? secretItem.finding
            : idItem.finding;

        const notes = [
          ...(base.notes ?? []),
          `Paired credentials found on lines ${idItem.finding.line} and ${secretItem.finding.line}.`,
        ];

        const secretVariables = [
          ...(idItem.finding.secretClass === "secret" ? idItem.finding.variables : []),
          ...(secretItem.finding.secretClass === "secret" ? secretItem.finding.variables : []),
        ];

        merged.push({
          finding: {
            ...base,
            variable: `${idItem.finding.variable} + ${secretItem.finding.variable}`,
            variables: [...idItem.finding.variables, ...secretItem.finding.variables],
            line: Math.min(idItem.finding.line, secretItem.finding.line),
            redactedValue: `${idItem.finding.redactedValue} + ${secretItem.finding.redactedValue}`,
            severity: higherSeverity,
            baseSeverity: higherSeverity,
            confidence:
              idItem.finding.confidence === "certain" || secretItem.finding.confidence === "certain"
                ? "certain"
                : "likely",
            secretClass: "secret",
            notes,
          },
          secretVariables,
        });
        continue;
      }
    }

    consumed.add(i);
    merged.push({
      finding: current.finding,
      secretVariables: current.secretVariables ?? current.finding.variables,
    });
  }

  return merged;
}

function buildSummary(
  totalEntries: number,
  findings: Finding[],
  suppressedFindings: number
): ScanSummary {
  const counts: Record<Severity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
  };
  let highestSeverity: Severity | null = null;
  let publicExposures = 0;

  for (const f of findings) {
    counts[f.severity]++;
    if (f.publicExposure) {
      publicExposures++;
    }
    if (
      highestSeverity === null ||
      SEVERITY_RANK[f.severity] > SEVERITY_RANK[highestSeverity]
    ) {
      highestSeverity = f.severity;
    }
  }

  return {
    totalEntries,
    totalFindings: findings.length,
    suppressedFindings,
    counts,
    highestSeverity,
    publicExposures,
  };
}

/**
 * Scan one or more .env file contents completely offline.
 */
export function scanFiles(
  inputs: readonly ScanFileInput[],
  options: ScanOptions = {}
): ScanReport {
  const nowMs = options.nowMs ?? Date.now();
  const scannedAt = options.scannedAt ?? new Date(nowMs).toISOString();
  const allTagged: TaggedFinding[] = [];
  const allWarnings: ParseWarning[] = [];
  const fileNames: string[] = [];
  let totalEntries = 0;

  for (const input of inputs) {
    if (input.file) {
      fileNames.push(input.file);
    }
    const { entries, warnings } = parseEnv(input.content);
    totalEntries += entries.length;
    allWarnings.push(...warnings);

    for (const entry of entries) {
      const rule = matchProviderRule(entry);
      if (rule) {
        const restUrl = findUpstashRestUrl(rule, entry, entries);
        allTagged.push({
          finding: findingFromRule(rule, entry, nowMs, input.file, restUrl),
          secretVariables: restUrl ? [entry.key] : undefined,
          pairGroup: rule.pairGroup,
          pairRole: rule.pairRole,
        });
        continue;
      }

      const jwtFinding = analyzeJwt(entry, input.file, nowMs);
      if (jwtFinding) {
        allTagged.push({ finding: jwtFinding });
        continue;
      }

      const connFinding = analyzeConnectionString(entry, input.file);
      if (connFinding) {
        allTagged.push({ finding: connFinding });
        continue;
      }

      const heuristicFinding = analyzeHeuristic(entry, input.file);
      if (heuristicFinding) {
        allTagged.push({ finding: heuristicFinding });
      }
    }
  }

  const paired = mergePairedFindings(allTagged);
  let suppressedFindings = 0;
  const findings = paired
    .map(({ finding, secretVariables }) =>
      applyPublicPrefixCheck(finding, secretVariables)
    )
    .filter((finding) => {
      if (!options.ignore?.(finding)) return true;
      suppressedFindings++;
      return false;
    })
    .sort((a, b) => {
      const sevDiff = SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
      if (sevDiff !== 0) return sevDiff;
      const fileDiff = (a.file ?? "").localeCompare(b.file ?? "");
      if (fileDiff !== 0) return fileDiff;
      return a.line - b.line;
    });

  return {
    version: CORE_VERSION,
    scannedAt,
    files: fileNames,
    findings,
    warnings: allWarnings,
    summary: buildSummary(totalEntries, findings, suppressedFindings),
  };
}

/**
 * Convenience wrapper to scan a single .env string.
 */
export function scanEnv(
  content: string,
  file?: string,
  options: ScanOptions = {}
): ScanReport {
  return scanFiles([{ file, content }], options);
}

/**
 * Returns true if any finding meets or exceeds the failOn severity threshold.
 */
export function shouldFail(report: ScanReport, failOn: Severity): boolean {
  const threshold = SEVERITY_RANK[failOn];
  return report.findings.some((f) => SEVERITY_RANK[f.severity] >= threshold);
}
