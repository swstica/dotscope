export type Severity = "critical" | "high" | "medium" | "low" | "info";

export const SEVERITY_ORDER: readonly Severity[] = [
  "info",
  "low",
  "medium",
  "high",
  "critical",
] as const;

export const SEVERITY_RANK: Record<Severity, number> = {
  info: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

export type Confidence = "certain" | "likely" | "verified";

export type SecretClass = "secret" | "publishable" | "config";

export type QuoteStyle = "none" | "single" | "double" | "backtick";

export interface EnvEntry {
  key: string;
  value: string;
  rawValue: string;
  line: number;
  endLine: number;
  quoteStyle: QuoteStyle;
  exported: boolean;
  interpolatedFrom?: string[];
}

export interface ParseWarning {
  line: number;
  message: string;
}

export interface ParseResult {
  entries: EnvEntry[];
  warnings: ParseWarning[];
}

export interface ProviderRule {
  id: string;
  provider: string;
  keyType: string;
  pattern: RegExp;
  keyNamePattern?: RegExp;
  validator?: (value: string, key: string) => boolean;
  severity: Severity;
  confidence: Confidence;
  secretClass: SecretClass;
  scopeReadableOffline: boolean;
  impact: string;
  smallestSafeScope: string;
  fixSteps: string[];
  createKeyUrl: string;
  revokeKeyUrl: string;
  docUrl: string;
  lastVerified: string;
  pairGroup?: "aws" | "twilio";
  pairRole?: "id" | "secret";
}

export interface JwtMetadata {
  alg?: string;
  role?: string;
  scope?: string;
  iss?: string;
  aud?: string | string[];
  exp?: number;
  isExpired: boolean;
  expiresFarFuture: boolean;
  missingExp: boolean;
}

export interface ConnectionStringMetadata {
  protocol: string;
  host?: string;
  port?: string;
  username?: string;
  database?: string;
  hasPassword: boolean;
  isSuperuser: boolean;
}

export interface FindingLocation {
  file?: string;
  variable: string;
  line: number;
}

export type LiveScopeAvailability = "reported" | "none" | "unavailable" | "full" | "unknown";

export interface LiveVerification {
  status: "verified" | "not-verified";
  provider: string;
  tokenType?: string;
  identity?: string;
  scopes?: string[];
  scopeAvailability: LiveScopeAvailability;
  scopeNote?: string;
  summary: string;
}

export interface Finding extends FindingLocation {
  id: string;
  variables: string[];
  locations?: FindingLocation[];
  redactedValue: string;
  provider: string;
  keyType: string;
  severity: Severity;
  baseSeverity: Severity;
  confidence: Confidence;
  secretClass: SecretClass;
  publicExposure: boolean;
  publicPrefix?: string;
  impact: string;
  smallestSafeScope: string;
  fixSteps: string[];
  createKeyUrl?: string;
  revokeKeyUrl?: string;
  docUrl?: string;
  lastVerified?: string;
  notes?: string[];
  live?: LiveVerification;
  jwt?: JwtMetadata;
  connectionString?: ConnectionStringMetadata;
}

export interface ScanSummary {
  totalEntries: number;
  totalFindings: number;
  suppressedFindings: number;
  counts: Record<Severity, number>;
  highestSeverity: Severity | null;
  publicExposures: number;
}

export interface ScanReport {
  version: string;
  scannedAt: string;
  files: string[];
  findings: Finding[];
  warnings: ParseWarning[];
  summary: ScanSummary;
}

export interface ScanFileInput {
  file?: string;
  content: string;
}

export interface ScanOptions {
  ignore?: (finding: Readonly<Finding>) => boolean;
  /** Override current timestamp (ms) for deterministic JWT expiry checks in tests. */
  nowMs?: number;
  /** Override scannedAt ISO string for deterministic reports in tests. */
  scannedAt?: string;
}
