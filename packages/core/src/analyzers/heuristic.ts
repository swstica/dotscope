import { redactSecret } from "../redact.js";
import type { EnvEntry, Finding } from "../types.js";

const SECRET_NAME_PATTERN =
  /(^|_)(SECRET|TOKEN|API_KEY|APIKEY|PRIVATE_KEY|PASSWORD|PASSWD|AUTH_KEY|AUTH_TOKEN|ACCESS_KEY|ACCESS_TOKEN|CLIENT_SECRET|SIGNING_KEY|ENCRYPTION_KEY|WEBHOOK_SECRET|MASTER_KEY|BEARER)$/i;

const IGNORE_NAME_PATTERN =
  /(^|_)(URL|URI|HOST|HOSTNAME|PORT|EMAIL|REGION|ENV|ENVIRONMENT|MODE|DEBUG|LOG_LEVEL|TIMEOUT|ENABLED|DISABLE|PATH|DIR|FILE|PUBLIC_KEY|PUBLISHABLE|VERSION|NAME|TITLE|LOCALE|TZ|TIMEZONE)$/i;

const PLACEHOLDER_PATTERNS: readonly RegExp[] = [
  /^(your|my|example|sample|test|dummy|fake|placeholder|changeme|replace[_-]?me|insert[_-]?here|todo|none|null|undefined|true|false)/i,
  /^<.*>$/,
  /^\$\{.*\}$/,
  /^x{6,}$/i,
  /^0{8,}$/,
  /^\*{4,}$/,
];

export function shannonEntropy(input: string): number {
  if (input.length === 0) return 0;
  const counts = new Map<string, number>();
  for (const ch of input) {
    counts.set(ch, (counts.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / input.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

export function isPlaceholder(value: string): boolean {
  const trimmed = value.trim();
  if (trimmed.length < 12) return true;
  if (/\s/.test(trimmed)) return true;
  return PLACEHOLDER_PATTERNS.some((re) => re.test(trimmed));
}

function countCharClasses(value: string): number {
  let classes = 0;
  if (/[a-z]/.test(value)) classes++;
  if (/[A-Z]/.test(value)) classes++;
  if (/[0-9]/.test(value)) classes++;
  if (/[^A-Za-z0-9]/.test(value)) classes++;
  return classes;
}

export function analyzeHeuristic(entry: EnvEntry, file?: string): Finding | null {
  if (IGNORE_NAME_PATTERN.test(entry.key)) {
    return null;
  }
  if (!SECRET_NAME_PATTERN.test(entry.key)) {
    return null;
  }
  if (isPlaceholder(entry.value)) {
    return null;
  }

  const trimmed = entry.value.trim();
  const entropy = shannonEntropy(trimmed);
  const classes = countCharClasses(trimmed);

  // Require either high entropy or mixed character classes with sufficient length
  const looksSecret =
    (trimmed.length >= 16 && entropy >= 3.2) ||
    (trimmed.length >= 12 && classes >= 3 && entropy >= 2.8);

  if (!looksSecret) {
    return null;
  }

  return {
    id: "heuristic-generic-secret",
    variable: entry.key,
    variables: [entry.key],
    file,
    line: entry.line,
    redactedValue: redactSecret(trimmed),
    provider: "Generic",
    keyType: "High-entropy secret (heuristic)",
    severity: "medium",
    baseSeverity: "medium",
    confidence: "likely",
    secretClass: "secret",
    publicExposure: false,
    impact:
      "Unrecognized credential with secret-like variable name and high entropy. If leaked, it could grant unauthorized access to whichever service consumes it.",
    smallestSafeScope:
      "Confirm which service uses this secret, scope it to minimum required permissions, and keep it out of client bundles and git history.",
    fixSteps: [
      "Verify which service or internal component reads this environment variable.",
      "Ensure the secret is never exposed under a public frontend prefix or committed to git.",
      "Rotate it with a newly generated high-entropy value if it was ever exposed.",
    ],
    notes: [`Matched by variable name + Shannon entropy (${entropy.toFixed(2)} bits/char).`],
  };
}
