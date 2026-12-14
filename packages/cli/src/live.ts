import { parseEnv, PROVIDER_RULES, type EnvEntry, type Finding, type ScanFileInput, type ScanReport } from "@dotscope/core";
import { checkAws } from "./live-aws.js";
import { createLiveRequest, unverified, type LiveProvider, type LiveRequest, type LiveResult } from "./live-request.js";

const GITHUB_RULES = new Set([
  "github-classic-pat", "github-fine-grained-pat", "github-oauth-token", "github-app-token",
]);
const STRIPE_RULES = new Set([
  "stripe-live-secret", "stripe-test-secret", "stripe-live-restricted", "stripe-test-restricted",
]);
const SLACK_RULES = new Set(["slack-user-token", "slack-bot-token", "slack-app-token"]);
const OPENAI_RULES = new Set([
  "openai-admin-key", "openai-project-key", "openai-service-account-key", "openai-legacy-key",
]);
const AWS_RULES = new Set(["aws-access-key-id", "aws-sts-access-key-id", "aws-secret-access-key"]);
const AWS_PAIR_RULES = PROVIDER_RULES.filter((rule) => AWS_RULES.has(rule.id));

function providerFor(id: string): LiveProvider | undefined {
  if (GITHUB_RULES.has(id)) return "GitHub";
  if (AWS_RULES.has(id)) return "AWS";
  if (STRIPE_RULES.has(id)) return "Stripe";
  if (SLACK_RULES.has(id)) return "Slack";
  if (OPENAI_RULES.has(id)) return "OpenAI";
  return undefined;
}

function safeField(value: unknown, secrets: readonly string[]): string | undefined {
  if (typeof value !== "string" || value.length > 4096 || !/^[\x20-\x7e]+$/.test(value)) return;
  return secrets.some((secret) => secret && value.includes(secret)) ? "[redacted]" : value;
}

function scopes(response: Response, secret: string): string {
  const header = response.headers.get("X-OAuth-Scopes");
  if (header === null) return "OAuth scopes not reported.";
  if (!header.trim()) return "OAuth scopes: none listed.";
  const reported = safeField(header, [secret]);
  return `OAuth scopes: ${reported ?? "[unavailable]"}.`;
}

async function responseObject(response: Response): Promise<Record<string, unknown> | null> {
  const data = await response.json();
  return data !== null && typeof data === "object" && !Array.isArray(data)
    ? data as Record<string, unknown>
    : null;
}

async function checkBearer(
  request: LiveRequest,
  provider: Exclude<LiveProvider, "AWS">,
  finding: Finding,
  token: string
): Promise<LiveResult> {
  const headers = { authorization: `Bearer ${token}` };
  switch (provider) {
    case "GitHub":
      return request(provider, { ...headers, accept: "application/vnd.github+json" }, (response) => ({
        verified: true,
        message: finding.id === "github-fine-grained-pat"
          ? "Fine-grained token; repo list and permissions not readable via /user."
          : scopes(response, token),
      }));
    case "Stripe":
      return request(provider, headers, async (response) => {
        const data = await responseObject(response);
        if (typeof data?.id !== "string" || !/^acct_[A-Za-z0-9]+$/.test(data.id)) {
          return unverified("Unexpected Stripe account response.");
        }
        const mode = finding.id.startsWith("stripe-live-") ? "Live" : "Test";
        const account = safeField(data.id, [token]) ?? "[unavailable]";
        const restriction = finding.id.endsWith("-restricted")
          ? " Restricted-key permissions are not readable via the Stripe API."
          : "";
        return { verified: true, message: `${mode} mode; Stripe account ${account}.${restriction}` };
      });
    case "Slack":
      return request(provider, headers, async (response) => {
        const data = await responseObject(response);
        if (data?.ok !== true) return unverified("Slack auth.test did not verify this token.");
        const safe = (value: unknown) => safeField(value, [token]);
        const team = safe(data.team) ?? safe(data.team_id) ?? "not reported";
        const user = safe(data.user) ?? safe(data.user_id) ?? "not reported";
        const bot = safe(data.bot_id);
        return {
          verified: true,
          message: `Workspace: ${team}; user: ${user}${bot ? `; bot: ${bot}` : ""}. ${scopes(response, token)}`,
        };
      });
    case "OpenAI":
      return request(provider, headers, () => ({
        verified: true,
        message: `Key accepted by /v1/models. Type from prefix: ${finding.keyType}. Other permissions not verified.`,
      }));
  }
}

function checkAwsFinding(
  request: LiveRequest,
  finding: Finding,
  entries: readonly EnvEntry[],
  cached: (key: string, check: () => Promise<LiveResult> | LiveResult) => Promise<LiveResult>
) {
  if (finding.variables.length !== 2) return unverified("AWS key ID and secret must be paired in the same file.");

  const [accessVariable, secretVariable] = finding.variables;
  const accessEntries = entries.filter((entry) => entry.key === accessVariable);
  const secretEntries = entries.filter((entry) => entry.key === secretVariable);
  const candidates = entries.filter((entry) => AWS_PAIR_RULES.some((rule) =>
    (!rule.keyNamePattern || rule.keyNamePattern.test(entry.key)) && rule.pattern.test(entry.value.trim())
  ));
  if (accessEntries.length !== 1 || secretEntries.length !== 1 || candidates.length !== 2) {
    return unverified("AWS key pairing is ambiguous; check one credential pair per file.");
  }

  const access = accessEntries[0]!.value.trim();
  const secret = secretEntries[0]!.value.trim();
  let session: string | undefined;
  if (finding.id === "aws-sts-access-key-id") {
    const sessions = entries.filter((entry) => entry.key === "AWS_SESSION_TOKEN");
    session = sessions.length === 1 ? sessions[0]!.value.trim() : undefined;
    if (!session) return unverified("Temporary AWS credentials require one AWS_SESSION_TOKEN in the same file.");
  }
  const credentials = [access, secret, ...(session ? [session] : [])];
  return cached(JSON.stringify(["AWS", ...credentials]), () =>
    checkAws(request, access, secret, session, (value) => safeField(value, credentials))
  );
}

export async function verifyFindings(
  report: ScanReport,
  inputs: readonly ScanFileInput[],
  announce: (text: string) => void
): Promise<ReadonlyMap<Finding, boolean>> {
  const entriesByFile = new Map(inputs.map((input) => [input.file, parseEnv(input.content).entries]));
  const request = createLiveRequest(announce);
  const results = new Map<string, LiveResult>();
  const verifiedByFinding = new Map<Finding, boolean>();
  const cached = async (key: string, check: () => Promise<LiveResult> | LiveResult) => {
    const existing = results.get(key);
    if (existing) return existing;
    const result = await check();
    results.set(key, result);
    return result;
  };

  for (const finding of report.findings) {
    const provider = providerFor(finding.id);
    if (!provider) continue;
    const entries = entriesByFile.get(finding.file) ?? [];
    let result: LiveResult;
    if (provider === "AWS") {
      result = await checkAwsFinding(request, finding, entries, cached);
    } else {
      const token = entries.find((entry) => entry.line === finding.line && entry.key === finding.variable)?.value.trim();
      if (!token) continue;
      result = await cached(JSON.stringify([provider, token]), () => checkBearer(request, provider, finding, token));
    }
    verifiedByFinding.set(finding, result.verified);
    if (result.verified) finding.confidence = "verified";
    (finding.notes ??= []).push(`Live ${result.verified ? "verified" : "not verified"}: ${result.message}`);
  }
  return verifiedByFinding;
}
