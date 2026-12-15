import { createHash } from "node:crypto";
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
  type FindingLocation,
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
  valueHash?: string;
  locations?: FindingLocation[];
  pairGroup?: "aws" | "twilio";
  pairRole?: "id" | "secret";
}

interface MergedFinding {
  finding: Finding;
  secretVariables: string[];
  valueHash?: string;
  locations: FindingLocation[];
}

function getLocation({ file, variable, line }: Finding): FindingLocation {
  return { file, variable, line };
}

function hashValue(value: string): string {
  return createHash("sha256").update(value, "utf16le").digest("hex");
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
          valueHash: secretItem.valueHash,
          locations: [getLocation(idItem.finding), getLocation(secretItem.finding)],
        });
        continue;
      }
    }

    consumed.add(i);
    merged.push({
      finding: current.finding,
      secretVariables: current.secretVariables ?? current.finding.variables,
      valueHash: current.valueHash,
      locations: current.locations ?? [getLocation(current.finding)],
    });
  }

  return merged;
}

function compareLocations(a: FindingLocation, b: FindingLocation): number {
  return (a.file ?? "").localeCompare(b.file ?? "") || a.line - b.line;
}

function compareSeverity(a: Finding, b: Finding): number {
  return SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
}

function compareAliasSources(a: Finding, b: Finding): number {
  return compareSeverity(a, b) || a.id.localeCompare(b.id) || compareLocations(a, b);
}

function groupDuplicates(items: MergedFinding[]): Finding[] {
  const findings: Finding[] = [];
  const byValue = new Map<string, MergedFinding[]>();
  for (const item of items) {
    if (item.valueHash === undefined) {
      findings.push(item.finding);
      continue;
    }
    const group = byValue.get(item.valueHash);
    if (group) group.push(item);
    else byValue.set(item.valueHash, [item]);
  }

  for (const group of byValue.values()) {
    if (new Set(group.map(({ finding }) => finding.file)).size === 1) {
      findings.push(...group.map(({ finding }) => finding));
      continue;
    }
    group.sort((a, b) =>
      compareSeverity(a.finding, b.finding) ||
      Number(b.finding.publicExposure) - Number(a.finding.publicExposure) ||
      b.locations.length - a.locations.length ||
      compareLocations(a.finding, b.finding)
    );
    const strongest = group[0]!;
    const representative = group.find(({ locations }) => locations.length > 1)?.finding ?? strongest.finding;
    const exposed = strongest.finding.publicExposure && !representative.publicExposure
      ? applyPublicPrefixCheck(representative, strongest.secretVariables)
      : representative;
    const baseSeverity = group.reduce((highest, { finding }) =>
      SEVERITY_RANK[finding.baseSeverity] > SEVERITY_RANK[highest] ? finding.baseSeverity : highest,
      representative.baseSeverity
    );
    const locations = group.flatMap((item) => item.locations).sort(compareLocations);
    findings.push({ ...exposed, severity: strongest.finding.severity, baseSeverity, locations });
  }
  return findings;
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
  const paired: MergedFinding[] = [];
  const allWarnings: ParseWarning[] = [];
  const fileNames: string[] = [];
  const unmatched: (FindingLocation & { valueHash: string })[] = [];
  const detectedByValue = new Map<string, Map<string | undefined, Finding>>();
  let totalEntries = 0;

  for (const input of inputs) {
    if (input.file) {
      fileNames.push(input.file);
    }
    const { entries, warnings } = parseEnv(input.content);
    totalEntries += entries.length;
    allWarnings.push(...warnings);

    const tagged: TaggedFinding[] = [];
    for (const entry of entries) {
      const rule = matchProviderRule(entry);
      const restUrl = rule ? findUpstashRestUrl(rule, entry, entries) : undefined;
      const finding = rule ? findingFromRule(rule, entry, nowMs, input.file, restUrl) :
        analyzeJwt(entry, input.file, nowMs) ??
        analyzeConnectionString(entry, input.file) ??
        analyzeHeuristic(entry, input.file);
      if (!finding) {
        if (inputs.length > 1) {
          unmatched.push({ file: input.file, variable: entry.key, line: entry.line, valueHash: hashValue(entry.value) });
        }
        continue;
      }

      const valueHash = inputs.length > 1 && finding.secretClass === "secret" ? hashValue(entry.value) : undefined;
      if (valueHash !== undefined) {
        const candidates = detectedByValue.get(valueHash) ?? new Map<string | undefined, Finding>();
        const existing = candidates.get(input.file);
        if (!existing || compareAliasSources(finding, existing) < 0) {
          candidates.set(input.file, finding);
        }
        detectedByValue.set(valueHash, candidates);
      }
      tagged.push({
        finding,
        valueHash,
        secretVariables: restUrl ? [entry.key] : undefined,
        locations: restUrl ? [
          { file: input.file, variable: restUrl.key, line: restUrl.line },
          { file: input.file, variable: entry.key, line: entry.line },
        ] : undefined,
        pairGroup: rule?.pairGroup,
        pairRole: rule?.pairRole,
      });
    }
    paired.push(...mergePairedFindings(tagged));
  }

  let suppressedFindings = 0;
  const unsuppressed: MergedFinding[] = [];
  function retain(item: MergedFinding) {
    const finding = applyPublicPrefixCheck(item.finding, item.secretVariables);
    if (options.ignore?.(finding)) suppressedFindings++;
    else unsuppressed.push({ ...item, finding });
  }

  for (const item of paired) retain(item);

  const localAliases: (MergedFinding & { valueHash: string })[] = [];
  for (const { valueHash, ...location } of unmatched) {
    const candidates = detectedByValue.get(valueHash);
    if (!candidates) continue;
    let source: Finding | undefined;
    for (const candidate of candidates.values()) {
      if (candidate.file !== location.file && (!source || compareAliasSources(candidate, source) < 0)) {
        source = candidate;
      }
    }
    const localSource = candidates.get(location.file);
    source ??= localSource;
    if (!source) continue;
    const finding = { ...source, ...location, variables: [location.variable] };
    const item = { finding, secretVariables: finding.variables, valueHash, locations: [location] };
    if (localSource) localAliases.push(item);
    else retain(item);
  }

  const retainedFilesByValue = new Map<string, Set<string | undefined>>();
  for (const { valueHash, finding } of unsuppressed) {
    if (valueHash === undefined) continue;
    const files = retainedFilesByValue.get(valueHash) ?? new Set();
    files.add(finding.file);
    retainedFilesByValue.set(valueHash, files);
  }
  for (const item of localAliases) {
    const files = retainedFilesByValue.get(item.valueHash);
    if (files && (files.size > 1 || !files.has(item.finding.file))) retain(item);
  }

  const findings = groupDuplicates(unsuppressed)
    .sort((a, b) => compareSeverity(a, b) || compareLocations(a, b));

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
