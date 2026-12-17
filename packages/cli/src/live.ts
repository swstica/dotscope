import { parseEnv, PROVIDER_RULES, type EnvEntry, type Finding, type LiveVerification, type ScanFileInput, type ScanReport } from "@dotscope/core";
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
const MAX_FIELD_LENGTH = 4096;
const recordedLiveNotes = new WeakMap<Finding, string>();

export function formatLiveNote(live: LiveVerification): string {
  return `Live ${live.status === "verified" ? "verified" : "not verified"}: ${live.summary}`;
}

export function isLiveNote(finding: Finding, note: string): boolean {
  return recordedLiveNotes.get(finding) === note ||
    (finding.live !== undefined && note === formatLiveNote(finding.live));
}

function providerFor(id: string): LiveProvider | undefined {
  if (GITHUB_RULES.has(id)) return "GitHub";
  if (AWS_RULES.has(id)) return "AWS";
  if (STRIPE_RULES.has(id)) return "Stripe";
  if (SLACK_RULES.has(id)) return "Slack";
  if (OPENAI_RULES.has(id)) return "OpenAI";
  return undefined;
}

function safeField(value: unknown, secrets: Iterable<string>): string | undefined {
  if (typeof value !== "string" || value.length > MAX_FIELD_LENGTH || !/^[\x20-\x7e]+$/.test(value)) return;
  for (const secret of secrets) {
    if (secret && value.includes(secret)) return "[redacted]";
  }
  return value;
}

function oauthScopes(
  response: Response,
  safe: (value: unknown) => string | undefined,
  missingNote: string
): Pick<LiveResult, "scopes" | "scopeAvailability" | "scopeNote"> {
  const header = response.headers.get("X-OAuth-Scopes");
  if (header === null) return { scopeAvailability: "unavailable", scopeNote: missingNote };
  const unreadable = {
    scopeAvailability: "unavailable",
    scopeNote: "X-OAuth-Scopes did not contain readable scope names.",
  } as const;
  if (header.length > MAX_FIELD_LENGTH) return unreadable;
  const listed = header.split(",").map((scope) => scope.trim()).filter(Boolean);
  if (listed.length === 0) {
    return { scopes: [], scopeAvailability: "none", scopeNote: "No OAuth scopes listed in X-OAuth-Scopes." };
  }
  const scopes = listed.map(safe).filter((scope) => scope !== undefined);
  if (scopes.length === 0) return unreadable;
  return { scopes, scopeAvailability: "reported" };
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
  token: string,
  safe: (value: unknown) => string | undefined
): Promise<LiveResult> {
  const headers = { authorization: `Bearer ${token}` };
  switch (provider) {
    case "GitHub":
      return request(provider, { ...headers, accept: "application/vnd.github+json" }, async (response) => {
        const data = await responseObject(response);
        const login = safe(data?.login);
        const type = safe(data?.type);
        const identity = login ? `login ${login}${type ? ` (${type})` : ""}` : undefined;
        const message = `${finding.keyType} accepted by /user${identity ? `; ${identity}` : ""}.`;
        if (finding.id === "github-fine-grained-pat") {
          return {
            verified: true,
            identity,
            message,
            scopeAvailability: "unavailable",
            scopeNote: "GitHub /user does not expose repository list or granular permissions for fine-grained PATs.",
          };
        }
        const scope = oauthScopes(response, safe, "Provider did not return X-OAuth-Scopes for this token.");
        const listed = scope.scopes?.length ? safe(scope.scopes.join(", ")) : undefined;
        return {
          verified: true,
          identity,
          ...scope,
          message: listed ? `${message} OAuth scopes: ${listed}.` : message,
        };
      });
    case "Stripe":
      return request(provider, headers, async (response) => {
        const data = await responseObject(response);
        if (typeof data?.id !== "string" || !/^acct_[A-Za-z0-9]+$/.test(data.id)) {
          return unverified("Unexpected Stripe account response.");
        }
        const mode = finding.id.startsWith("stripe-live-") ? "Live" : "Test";
        const account = safe(data.id) ?? "[unavailable]";
        const identity = `${mode} mode; Stripe account ${account}`;
        const capabilities = [
          typeof data.charges_enabled === "boolean" ? `charges ${data.charges_enabled ? "enabled" : "disabled"}` : undefined,
          typeof data.payouts_enabled === "boolean" ? `payouts ${data.payouts_enabled ? "enabled" : "disabled"}` : undefined,
        ].filter(Boolean);
        const restricted = finding.id.endsWith("-restricted");
        return {
          verified: true,
          identity,
          message: `${identity}${capabilities.length ? `; ${capabilities.join(", ")}` : ""}.`,
          scopeAvailability: restricted ? "unavailable" : "full",
          scopeNote: restricted
            ? "Stripe /v1/account does not expose granular permissions for restricted keys."
            : "Standard Stripe secret keys carry full account access rather than granular scopes.",
        };
      });
    case "Slack":
      return request(provider, headers, async (response) => {
        const data = await responseObject(response);
        if (data?.ok !== true) return unverified("Slack auth.test did not verify this token.");
        const team = safe(data.team) ?? safe(data.team_id) ?? "not reported";
        const user = safe(data.user) ?? safe(data.user_id) ?? "not reported";
        const bot = safe(data.bot_id);
        const identity = `Workspace: ${team}; user: ${user}${bot ? `; bot: ${bot}` : ""}`;
        const scope = oauthScopes(response, safe, "Slack auth.test did not return X-OAuth-Scopes for this token.");
        const listed = scope.scopes?.length ? safe(scope.scopes.join(", ")) : undefined;
        return {
          verified: true,
          identity,
          ...scope,
          message: `${identity}.${listed ? ` OAuth scopes: ${listed}.` : ""}`,
        };
      });
    case "OpenAI":
      return request(provider, headers, async (response) => {
        const data = await responseObject(response);
        const count = Array.isArray(data?.data) ? data.data.length : undefined;
        return {
          verified: true,
          message: `Key accepted by /v1/models${count === undefined ? "" : ` (${count} ${count === 1 ? "model" : "models"} accessible)`}. Type from prefix: ${finding.keyType}.`,
          scopeAvailability: "unavailable",
          scopeNote: "OpenAI /v1/models does not expose granular key permissions or project/organization scopes.",
        };
      });
  }
}

function checkAwsFinding(
  request: LiveRequest,
  finding: Finding,
  entries: readonly EnvEntry[],
  safe: (value: unknown) => string | undefined,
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
    checkAws(request, access, secret, session, (value) => {
      const field = safeField(value, credentials);
      return field === "[redacted]" ? field : safe(field);
    })
  );
}

export async function verifyFindings(
  report: ScanReport,
  inputs: readonly ScanFileInput[],
  announce: (text: string) => void
): Promise<void> {
  const entriesByFile = new Map(inputs.map((input) => [input.file, parseEnv(input.content).entries]));
  const secrets = new Set<string>();
  for (const finding of report.findings) {
    if (finding.secretClass !== "secret") continue;
    for (const entry of entriesByFile.get(finding.file) ?? []) {
      if (finding.variables.includes(entry.key) && (finding.variables.length > 1 || entry.line === finding.line)) {
        secrets.add(entry.value.trim());
      }
    }
  }
  const safe = (value: unknown) => safeField(value, secrets);
  const request = createLiveRequest(announce);
  const results = new Map<string, LiveResult>();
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
      result = await checkAwsFinding(request, finding, entries, safe, cached);
    } else {
      const token = entries.find((entry) => entry.line === finding.line && entry.key === finding.variable)?.value.trim();
      if (!token) continue;
      result = await cached(JSON.stringify([provider, token]), () => checkBearer(request, provider, finding, token, safe));
    }
    finding.live = {
      status: result.verified ? "verified" : "not-verified",
      provider,
      tokenType: finding.keyType,
      identity: result.identity,
      scopes: result.scopes,
      scopeAvailability: result.scopeAvailability,
      scopeNote: result.scopeNote,
      summary: result.message,
    };
    if (result.verified) finding.confidence = "verified";
    const note = formatLiveNote(finding.live);
    (finding.notes ??= []).push(note);
    recordedLiveNotes.set(finding, note);
  }
}
