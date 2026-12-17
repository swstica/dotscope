import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { scanFiles, type ScanReport } from "@dotscope/core";
import { FAKE } from "../../core/test/fixtures.js";
import { formatJson, formatTable } from "../src/format.js";
import { runCli } from "../src/index.js";
import { checkAws, signIdentityRequest } from "../src/live-aws.js";
import { createLiveRequest } from "../src/live-request.js";
import { verifyFindings } from "../src/live.js";

let cwd: string;
let fetchMock: ReturnType<typeof vi.fn<typeof fetch>>;

beforeEach(() => {
  cwd = mkdtempSync(join(tmpdir(), "dotscope-live-test-"));
  fetchMock = vi.fn<typeof fetch>().mockRejectedValue(new Error("Unexpected request"));
  vi.stubGlobal("fetch", fetchMock);
});

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  rmSync(cwd, { recursive: true, force: true });
});

async function scan(lines: string[], flags = ["--live", "--json"]) {
  writeFileSync(join(cwd, ".env"), lines.join("\n") + "\n");
  let out = "";
  let err = "";
  const exit = await runCli(flags, {
    cwd,
    stdout: (text) => { out += text; },
    stderr: (text) => { err += text; },
  });
  return { out, err, exit };
}

function finding(out: string, id: string) {
  const report: ScanReport = JSON.parse(out);
  return report.findings.find((item) => item.id === id);
}

describe("opt-in live checks", () => {
  it("does not send credentials for suppressed findings even when live checks are enabled", async () => {
    writeFileSync(join(cwd, ".dotscopeignore"), "github-classic-pat:GH_TOKEN\n");
    const { out, err, exit } = await scan([`GH_TOKEN=${FAKE.githubClassicPat()}`]);
    expect(exit).toBe(0);
    expect(err).toBe("");
    expect(fetchMock).not.toHaveBeenCalled();
    expect(JSON.parse(out).summary.suppressedFindings).toBe(1);
  });

  it("does not call providers by default, even with supported credentials", async () => {
    const { out, err } = await scan([`GH_TOKEN=${FAKE.githubClassicPat()}`], ["--json"]);
    expect(fetchMock).not.toHaveBeenCalled();
    expect(err).toBe("");
    expect(finding(out, "github-classic-pat")?.confidence).toBe("certain");
    expect(finding(out, "github-classic-pat")).not.toHaveProperty("live");
  });

  it.each([
    {
      id: "github-classic-pat", token: FAKE.githubClassicPat(), method: "GET",
      url: "https://api.github.com/user", data: { login: "synthetic-user", type: "User" },
      headers: { "X-OAuth-Scopes": "repo, , read:org" }, note: "OAuth scopes: repo, read:org.",
      live: { provider: "GitHub", identity: "login synthetic-user (User)", scopeAvailability: "reported", scopes: ["repo", "read:org"] },
    },
    {
      id: "github-classic-pat", token: FAKE.githubClassicPat(), method: "GET",
      url: "https://api.github.com/user", data: { login: "synthetic-user" },
      note: "login synthetic-user.",
      live: {
        provider: "GitHub", identity: "login synthetic-user", scopeAvailability: "unavailable",
        scopeNote: "Provider did not return X-OAuth-Scopes for this token.",
      },
    },
    {
      id: "github-classic-pat", token: FAKE.githubClassicPat(), method: "GET",
      url: "https://api.github.com/user", data: {},
      headers: { "X-OAuth-Scopes": "" }, note: "accepted by /user.",
      live: {
        provider: "GitHub", scopeAvailability: "none", scopes: [],
        scopeNote: "No OAuth scopes listed in X-OAuth-Scopes.",
      },
    },
    {
      id: "github-fine-grained-pat", token: FAKE.githubFineGrainedPat(), method: "GET",
      url: "https://api.github.com/user", data: { login: "synthetic-user" },
      headers: { "X-OAuth-Scopes": "repo" },
      note: "Fine-grained personal access token (github_pat_) accepted by /user; login synthetic-user.",
      live: {
        provider: "GitHub", identity: "login synthetic-user", scopeAvailability: "unavailable",
        scopeNote: "GitHub /user does not expose repository list or granular permissions for fine-grained PATs.",
      },
    },
    {
      id: "stripe-test-restricted", token: FAKE.stripeTestRestricted(), method: "GET",
      url: "https://api.stripe.com/v1/account", data: { id: "acct_SYNTHETIC" },
      note: "Test mode; Stripe account acct_SYNTHETIC.",
      live: {
        provider: "Stripe", identity: "Test mode; Stripe account acct_SYNTHETIC", scopeAvailability: "unavailable",
        scopeNote: "Stripe /v1/account does not expose granular permissions for restricted keys.",
      },
    },
    {
      id: "stripe-live-secret", token: FAKE.stripeLiveSecret(), method: "GET",
      url: "https://api.stripe.com/v1/account",
      data: { id: "acct_SYNTHETIC", charges_enabled: true, payouts_enabled: false },
      note: "Live mode; Stripe account acct_SYNTHETIC; charges enabled, payouts disabled.",
      live: {
        provider: "Stripe", identity: "Live mode; Stripe account acct_SYNTHETIC", scopeAvailability: "full",
        scopeNote: "Standard Stripe secret keys carry full account access rather than granular scopes.",
      },
    },
    {
      id: "slack-bot-token", token: FAKE.slackBotToken(), method: "POST",
      url: "https://slack.com/api/auth.test",
      data: { ok: true, team: "Synthetic Workspace", user: "demo-bot", bot_id: "B000" },
      headers: { "x-oauth-scopes": "commands, chat:write" },
      note: "Workspace: Synthetic Workspace; user: demo-bot; bot: B000. OAuth scopes: commands, chat:write.",
      live: {
        provider: "Slack", identity: "Workspace: Synthetic Workspace; user: demo-bot; bot: B000",
        scopeAvailability: "reported", scopes: ["commands", "chat:write"],
      },
    },
    {
      id: "slack-bot-token", token: FAKE.slackBotToken(), method: "POST",
      url: "https://slack.com/api/auth.test",
      data: { ok: true, team_id: "T000", user_id: "U000", bot_id: "B000" },
      note: "Workspace: T000; user: U000; bot: B000.",
      live: {
        provider: "Slack", identity: "Workspace: T000; user: U000; bot: B000",
        scopeAvailability: "unavailable", scopeNote: "Slack auth.test did not return X-OAuth-Scopes for this token.",
      },
    },
    {
      id: "openai-project-key", token: FAKE.openaiProject(), method: "GET",
      url: "https://api.openai.com/v1/models",
      data: { object: "list", data: [{ id: "synthetic-model" }, { id: "another-model" }, { id: FAKE.openaiProject() }] },
      note: "Key accepted by /v1/models (3 models accessible). Type from prefix: Project API key",
      live: {
        provider: "OpenAI", scopeAvailability: "unavailable",
        scopeNote: "OpenAI /v1/models does not expose granular key permissions or project/organization scopes.",
      },
    },
  ])("checks $id with only the exact allowlisted request", async (sample) => {
    fetchMock.mockResolvedValueOnce(Response.json(sample.data, { headers: sample.headers }));
    const { out, err } = await scan([`TOKEN=${sample.token}`]);
    expect(fetchMock).toHaveBeenCalledExactlyOnceWith(sample.url, expect.objectContaining({
      method: sample.method,
      headers: expect.objectContaining({ authorization: `Bearer ${sample.token}` }),
      body: undefined,
      redirect: "manual",
      signal: expect.any(AbortSignal),
    }));
    expect(err).toContain(`${sample.method} ${sample.url}`);
    expect(out).not.toContain(sample.token);
    expect(err).not.toContain(sample.token);
    const result = finding(out, sample.id);
    expect(result?.confidence).toBe("verified");
    expect(result?.notes).toContainEqual(expect.stringContaining(sample.note));
    expect(result?.live).toEqual({
      ...sample.live,
      status: "verified",
      tokenType: result?.keyType,
      summary: expect.stringContaining(sample.note),
    });
  });

  it("announces the target before calling fetch and reports live mode in the table", async () => {
    writeFileSync(join(cwd, ".env"), `GH_TOKEN=${FAKE.githubClassicPat()}\n`);
    const events: string[] = [];
    fetchMock.mockImplementationOnce(async () => {
      events.push("fetch");
      return Response.json({ login: "synthetic-user" });
    });
    const exit = await runCli(["--live"], {
      cwd,
      stdout: (text) => events.push(text),
      stderr: (text) => events.push(text),
    });
    expect(events[0]).toBe("dotscope: live GitHub GET https://api.github.com/user\n");
    expect(events[1]).toBe("fetch");
    expect(events[2]).toContain("live checks enabled");
    expect(events[2]).toContain("Live:      verified: Classic personal access token (ghp_) accepted by /user; login synthetic-user.");
    expect(events[2]).toContain("Scopes:    Provider did not return X-OAuth-Scopes for this token.");
    expect(events[2]).not.toContain("Note:      Live verified:");
    expect(exit).toBe(1);
  });

  it.each([
    [200, "verified", "reported", true],
    [200, "verified", "unavailable", false],
    [403, "not-verified", "unknown", true],
  ])("reports HTTP %i as %s with %s scopes in SARIF without provider data", async (status, outcome, availability, withScopes) => {
    const token = FAKE.githubClassicPat();
    const otherToken = FAKE.twilioAuthToken();
    fetchMock.mockResolvedValueOnce(Response.json(
      { login: "synthetic-user", error: otherToken },
      { status, headers: withScopes ? { "X-OAuth-Scopes": `synthetic:scope, ${token}, ${otherToken}` } : undefined }
    ));
    const { out, err, exit } = await scan([
      `GH_TOKEN=${token}`,
      `TWILIO_AUTH_TOKEN=${otherToken}`,
    ], ["--live", "--format", "sarif"]);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(exit).toBe(1);
    expect(err).toContain("live GitHub GET https://api.github.com/user");
    for (const value of [token, otherToken, "OAuth scopes", "[redacted]", "synthetic-user", "synthetic:scope"]) {
      expect(out + err).not.toContain(value);
    }
    const { results } = JSON.parse(out).runs[0];
    expect(results).toHaveLength(2);
    expect(results[0]).toMatchObject({
      ruleId: "github-classic-pat",
      properties: { liveVerification: outcome, liveScopeAvailability: availability },
    });
    if (availability === "unavailable") {
      expect(results[0].properties.liveScopeLimitation).toBe("Provider did not return X-OAuth-Scopes for this token.");
    } else {
      expect(results[0].properties).not.toHaveProperty("liveScopeLimitation");
    }
    expect(results[1].ruleId).toBe("twilio-auth-token");
    expect(results[1]).not.toHaveProperty("properties");
  });

  it.each([401, 403])("does not retry HTTP %i or duplicate credentials and hides the error body", async (status) => {
    const token = FAKE.githubClassicPat();
    fetchMock.mockResolvedValueOnce(Response.json({ error: token }, { status }));
    const { out, err, exit } = await scan([`A_TOKEN=${token}`, `B_TOKEN=${token}`]);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(out).toContain(`Authentication or permission refused (HTTP ${status})`);
    expect(out + err).not.toContain(token);
    expect((JSON.parse(out) as ScanReport).findings.map(({ confidence }) => confidence)).toEqual(["certain", "certain"]);
    expect(finding(out, "github-classic-pat")?.live).toMatchObject({
      status: "not-verified", scopeAvailability: "unknown",
    });
    expect(exit).toBe(1);
  });

  it("does not follow redirects or expose their targets", async () => {
    fetchMock.mockResolvedValueOnce(Response.redirect("https://example.test/not-allowlisted"));
    const { out, err } = await scan([`GH_TOKEN=${FAKE.githubClassicPat()}`]);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(out).toContain("Redirect refused.");
    expect(out + err).not.toContain("example.test");
  });

  it("reports provider rate limiting and does not retry", async () => {
    fetchMock.mockResolvedValueOnce(new Response(null, { status: 429 }));
    const { out } = await scan([`GH_TOKEN=${FAKE.githubClassicPat()}`]);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(out).toContain("Live not verified: Rate limited (HTTP 429).");
  });

  it("uses a five second timeout and never displays raw exception details", async () => {
    const token = FAKE.openaiProject();
    const timeout = vi.spyOn(AbortSignal, "timeout").mockReturnValue(AbortSignal.abort());
    fetchMock.mockRejectedValueOnce(new Error(`Unexpected error reflecting ${token}`));
    const { out, err } = await scan([`OPENAI_API_KEY=${token}`]);
    expect(timeout).toHaveBeenCalledExactlyOnceWith(5000);
    expect(out).toContain("Request timed out.");
    expect(out + err).not.toContain(token);
  });

  it("handles Slack auth errors returned as HTTP 200 without exposing error data", async () => {
    const token = FAKE.slackUserToken();
    fetchMock.mockResolvedValueOnce(Response.json({ ok: false, error: `invalid_auth: ${token}` }));
    const { out, err } = await scan([`SLACK_TOKEN=${token}`]);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(finding(out, "slack-user-token")?.confidence).toBe("certain");
    expect(out).toContain("Live not verified: Slack auth.test did not verify this token.");
    expect(out + err).not.toContain(token);
  });

  it("suppresses credentials reflected in successful response fields", async () => {
    const token = FAKE.slackBotToken();
    const otherToken = FAKE.twilioAuthToken();
    fetchMock.mockResolvedValueOnce(Response.json({ ok: true, team: token, user: otherToken }, {
      headers: { "x-oauth-scopes": token },
    }));
    const { out, err } = await scan([`SLACK_TOKEN=${token}`, `TWILIO_AUTH_TOKEN=${otherToken}`]);
    expect(out).toContain("Workspace: [redacted]");
    expect(out).toContain("user: [redacted]");
    expect(out).toContain("OAuth scopes: [redacted]");
    expect(finding(out, "slack-bot-token")?.live?.scopes).toEqual(["[redacted]"]);
    expect(out + err).not.toContain(token);
    expect(out + err).not.toContain(otherToken);
  });

  it("reports zero accessible models when the OpenAI models list is empty", async () => {
    fetchMock.mockResolvedValueOnce(Response.json({ data: [] }));
    const { out } = await scan([`OPENAI_API_KEY=${FAKE.openaiProject()}`]);
    expect(finding(out, "openai-project-key")?.live?.summary).toContain("(0 models accessible)");
  });

  it("does not emit malformed provider response bodies", async () => {
    const token = FAKE.githubClassicPat();
    fetchMock.mockResolvedValueOnce(new Response(token));
    const { out, err } = await scan([`GH_TOKEN=${token}`]);
    expect(finding(out, "github-classic-pat")?.live).toMatchObject({
      status: "not-verified", scopeAvailability: "unknown", summary: "Request or response could not be processed.",
    });
    expect(out + err).not.toContain(token);
  });

  it("never sends publishable keys or credentials without a supported adapter", async () => {
    const { err } = await scan([
      `STRIPE_KEY=${FAKE.stripePublishableLive()}`,
      `SUPABASE_KEY=${FAKE.supabaseServiceRoleJwt()}`,
    ]);
    expect(fetchMock).not.toHaveBeenCalled();
    expect(err).toBe("");
  });
});

describe("AWS GetCallerIdentity", () => {
  it("renders Live once in the table while retaining paired credential notes", async () => {
    const inputs = [{
      file: ".env",
      content: `AWS_ACCESS_KEY_ID=${FAKE.awsAccessKeyId()}\nAWS_SECRET_ACCESS_KEY=${FAKE.awsSecretKey()}\n`,
    }];
    const report = scanFiles(inputs);
    fetchMock.mockResolvedValueOnce(new Response(
      "<GetCallerIdentityResult><Account>000000000000</Account>" +
      "<Arn>arn:aws:iam::000000000000:root</Arn></GetCallerIdentityResult>"
    ));
    await verifyFindings(report, inputs, vi.fn());

    const json = formatJson(report);
    const pairNote = "Paired credentials found on lines 1 and 2.";
    const summary = "AWS account 000000000000; root ARN arn:aws:iam::000000000000:root.";
    expect(finding(json, "aws-access-key-id")?.notes).toEqual(expect.arrayContaining([
      pairNote,
      `Live verified: ${summary}`,
    ]));

    const expectTable = (result: ScanReport, displaySummary: string) => {
      const table = formatTable(result, { color: false, live: true });
      expect(table.match(/^   Live:/gm)).toHaveLength(1);
      expect(table).toContain(`Live:      verified: ${displaySummary}`);
      expect(table).toContain(`Note:      ${pairNote}`);
      expect(table).not.toContain("Note:      Live verified:");
    };

    expectTable(JSON.parse(json), summary);
    const live = report.findings[0]!.live!;
    live.summary = "Updated identity summary.";
    expectTable(report, live.summary);
  });

  it("sanitizes the AWS UserId before including it in a live result", async () => {
    const access = FAKE.awsAccessKeyId();
    const secret = FAKE.awsSecretKey();
    fetchMock.mockResolvedValueOnce(new Response(
      "<GetCallerIdentityResult><Account>000000000000</Account>" +
      "<Arn>arn:aws:iam::000000000000:root</Arn>" +
      `<UserId>${secret}</UserId></GetCallerIdentityResult>`
    ));
    const safe = vi.fn((value: unknown) => value === secret ? "[redacted]" : String(value));
    const result = await checkAws(createLiveRequest(vi.fn()), access, secret, undefined, safe);
    expect(safe).toHaveBeenCalledWith(secret);
    expect(result.message).toContain("user ID [redacted]");
    expect(result.message).not.toContain(secret);
  });

  it("checks the complete pair when a grouped AWS secret also has a public alias", async () => {
    const secret = FAKE.awsSecretKey();
    writeFileSync(join(cwd, ".env.local"), `PAYMENT_SETTING=${secret}\n`);
    fetchMock.mockResolvedValueOnce(new Response(
      '<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">' +
      "<GetCallerIdentityResult><Arn>arn:aws:iam::000000000000:user/synthetic-user</Arn>" +
      "<Account>000000000000</Account></GetCallerIdentityResult></GetCallerIdentityResponse>"
    ));

    const { out } = await scan([
      `AWS_ACCESS_KEY_ID=${FAKE.awsAccessKeyId()}`,
      `AWS_SECRET_ACCESS_KEY=${secret}`,
      `VITE_PAYMENT=${secret}`,
    ]);
    expect(fetchMock).toHaveBeenCalledExactlyOnceWith("https://sts.amazonaws.com/", expect.any(Object));
    expect(finding(out, "aws-access-key-id")).toMatchObject({
      file: ".env", confidence: "verified", severity: "critical", publicExposure: true, publicPrefix: "VITE_",
      impact: expect.stringContaining("EXPOSED TO BROWSER"),
      locations: expect.arrayContaining([{ file: ".env", variable: "VITE_PAYMENT", line: 3 }]),
    });
    expect(JSON.parse(out).findings).toHaveLength(1);
  });

  it("checks a complete AWS pair instead of an equally severe standalone duplicate", async () => {
    const secret = FAKE.awsSecretKey();
    writeFileSync(join(cwd, ".env.local"), [
      `AWS_ACCESS_KEY_ID=${FAKE.awsAccessKeyId()}`,
      `AWS_SECRET_ACCESS_KEY=${secret}`,
    ].join("\n"));
    fetchMock.mockResolvedValueOnce(new Response(
      '<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">' +
      "<GetCallerIdentityResult><Arn>arn:aws:iam::000000000000:user/synthetic-user</Arn>" +
      "<Account>000000000000</Account></GetCallerIdentityResult></GetCallerIdentityResponse>"
    ));

    const { out } = await scan([`AWS_SECRET_ACCESS_KEY=${secret}`]);
    expect(fetchMock).toHaveBeenCalledExactlyOnceWith("https://sts.amazonaws.com/", expect.any(Object));
    expect(finding(out, "aws-access-key-id")).toMatchObject({ file: ".env.local", confidence: "verified" });
    expect(JSON.parse(out).findings).toHaveLength(1);
  });

  it("signs the fixed STS operation and includes the session token in the signature", () => {
    const accessKey = FAKE.awsStsKeyId();
    const headers = signIdentityRequest(accessKey, "SYNTHETIC-SECRET", "FAKESESSIONONLY", new Date("2026-12-09T00:00:00.000Z"));
    expect(headers["x-amz-date"]).toBe("20261209T000000Z");
    expect(headers["x-amz-security-token"]).toBe("FAKESESSIONONLY");
    expect(headers.authorization).toBe(
      `AWS4-HMAC-SHA256 Credential=${accessKey}/20261209/us-east-1/sts/aws4_request, ` +
      "SignedHeaders=content-type;host;x-amz-date;x-amz-security-token, " +
      "Signature=809906ecc4017d0f78344b86e400931e65e422cfa144b1d690166ea64e9f977f"
    );
  });

  it.each([
    ["iam", "root", "root"],
    ["iam", "user/synthetic-user", "IAM user"],
    ["iam", "role/synthetic-role", "IAM role"],
    ["sts", "assumed-role/synthetic-role/synthetic-session", "IAM role"],
  ])("sends only the signed read-only action and reports an %s %s identity", async (service, resource, principal) => {
    const access = service === "sts" ? FAKE.awsStsKeyId() : FAKE.awsAccessKeyId();
    const secret = FAKE.awsSecretKey();
    const session = "FAKELOCALSESSIONONLY";
    const arn = `arn:aws:${service}::000000000000:${resource}`;
    const userId = service === "sts" ? "SYNTHETIC-ID:synthetic-session" : undefined;
    fetchMock.mockResolvedValueOnce(new Response(
      `<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">` +
      `<GetCallerIdentityResult><Arn>${arn}</Arn><Account>000000000000</Account>` +
      (userId ? `<UserId>${userId}</UserId>` : "") +
      "</GetCallerIdentityResult></GetCallerIdentityResponse>"
    ));
    const { out, err } = await scan([
      `AWS_ACCESS_KEY_ID=${access}`,
      `AWS_SECRET_ACCESS_KEY=${secret}`,
      ...(service === "sts" ? [`AWS_SESSION_TOKEN=${session}`] : []),
    ]);
    expect(fetchMock).toHaveBeenCalledExactlyOnceWith("https://sts.amazonaws.com/", expect.objectContaining({
      method: "POST",
      body: "Action=GetCallerIdentity&Version=2011-06-15",
      headers: expect.objectContaining({ authorization: expect.stringContaining(`Credential=${access}/`) }),
      redirect: "manual",
    }));
    const headers = new Headers(fetchMock.mock.calls[0]?.[1]?.headers);
    expect(headers.get("x-amz-security-token")).toBe(service === "sts" ? session : null);
    expect(err).toContain("AWS POST https://sts.amazonaws.com/ (sts:GetCallerIdentity)");
    for (const raw of [access, secret, session, headers.get("authorization")!]) {
      expect(out + err).not.toContain(raw);
    }
    const result = finding(out, service === "sts" ? "aws-sts-access-key-id" : "aws-access-key-id");
    expect(result?.confidence).toBe("verified");
    const identity = `AWS account 000000000000; ${principal} ARN ${arn}`;
    const summary = `${identity}${userId ? `; user ID ${userId}` : ""}.`;
    expect(result?.notes).toContain(`Live verified: ${summary}`);
    expect(result?.live).toMatchObject({
      status: "verified", provider: "AWS", identity, summary, scopeAvailability: "unavailable",
      scopeNote: "AWS sts:GetCallerIdentity returns caller identity only and does not expose IAM policies or permissions.",
    });
  });

  it("skips incomplete or ambiguous AWS credentials without calling STS", async () => {
    const incomplete = await scan([`AWS_ACCESS_KEY_ID=${FAKE.awsAccessKeyId()}`]);
    expect(incomplete.out).toContain("AWS key ID and secret must be paired in the same file.");
    const temporary = await scan([
      `AWS_ACCESS_KEY_ID=${FAKE.awsStsKeyId()}`, `AWS_SECRET_ACCESS_KEY=${FAKE.awsSecretKey()}`,
    ]);
    expect(temporary.out).toContain("Temporary AWS credentials require one AWS_SESSION_TOKEN");
    const ambiguous = await scan([
      `AWS_ACCESS_KEY_ID=${FAKE.awsAccessKeyId()}`, `AWS_SECRET_ACCESS_KEY=${FAKE.awsSecretKey()}`,
      `SECOND_AWS_SECRET_KEY=${FAKE.awsSecretKey()}`,
    ]);
    expect(ambiguous.out).toContain("AWS key pairing is ambiguous");
    expect(fetchMock).not.toHaveBeenCalled();
  });
});
