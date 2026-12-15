import { join } from "node:path";
import { CORE_VERSION, scanFiles } from "@dotscope/core";
import { describe, expect, it } from "vitest";
import { FAKE, makeJwt } from "../../core/test/fixtures.js";
import { formatSarif } from "../src/sarif.js";

describe("formatSarif", () => {
  it("maps all severities to SARIF levels and defines each referenced rule once", () => {
    const file = join("test data", ".env#fake");
    const testSecret = FAKE.stripeTestSecret();
    const report = scanFiles([{
      file,
      content: [
        `VITE_TEST=${testSecret}`,
        `GITHUB_TOKEN=${FAKE.githubClassicPat()}`,
        `STRIPE_RESTRICTED=${FAKE.stripeLiveRestricted()}`,
        `STRIPE_TEST=${testSecret}`,
        `STRIPE_PUBLIC=${FAKE.stripePublishableLive()}`,
      ].join("\n"),
    }]);
    const sarif = JSON.parse(formatSarif(report));
    expect(sarif.version).toBe("2.1.0");
    expect(sarif.$schema).toBe("https://json.schemastore.org/sarif-2.1.0.json");
    expect(sarif.runs).toHaveLength(1);
    const { tool, results } = sarif.runs[0];
    expect(tool.driver).toMatchObject({ name: "dotscope", version: CORE_VERSION });
    expect(results.map((result: { level: string }) => result.level)).toEqual([
      "error", "error", "warning", "note", "note",
    ]);
    expect(tool.driver.rules.map((rule: { id: string }) => rule.id)).toEqual([
      ...new Set(report.findings.map((finding) => finding.id)),
    ]);
    expect(results).toEqual(report.findings.map((finding) => ({
      ruleId: finding.id,
      level: expect.any(String),
      message: { text: expect.stringContaining("Value omitted.") },
      locations: [{
        physicalLocation: {
          artifactLocation: { uri: "test%20data/.env%23fake" },
          region: { startLine: finding.line },
        },
      }],
    })));
    expect(results[0].message.text).toContain("public environment variable");
  });

  it("does not serialize raw values, masked fingerprints, or decoded credential data", () => {
    const fakeSecret = FAKE.githubClassicPat();
    const jwt = makeJwt({ iss: fakeSecret, role: "admin" });
    const password = "SyntheticDatabasePassword123";
    const report = scanFiles([{
      content: `GITHUB_TOKEN=${fakeSecret}\nAUTH_TOKEN=${jwt}\nDATABASE_URL=postgres://${password}:${password}@db.example.test/app\n`,
    }]);
    expect(report.findings).toHaveLength(3);
    const output = formatSarif(report);
    for (const value of [fakeSecret, jwt, password, ...report.findings.map((finding) => finding.redactedValue)]) {
      expect(output).not.toContain(value);
    }
    expect(JSON.parse(output).runs[0].results[0]).not.toHaveProperty("locations");
  });

  it("emits an empty run for a clean scan", () => {
    expect(JSON.parse(formatSarif(scanFiles([]))).runs).toEqual([{
      tool: { driver: { name: "dotscope", version: CORE_VERSION, rules: [] } },
      results: [],
    }]);
  });

  it("annotates a public alias ahead of a private paired credential", () => {
    const value = FAKE.upstashRedisToken();
    const report = scanFiles([
      { file: "z.env", content: `UPSTASH_REDIS_REST_URL=https://fixture-redis.upstash.io\nUPSTASH_REDIS_REST_TOKEN=${value}` },
      { file: "a.env", content: `PRIVATE_SETTING=${value}\nVITE_PAYMENT=${value}\nNEXT_PUBLIC_PAYMENT=${value}` },
    ]);

    expect(JSON.parse(formatSarif(report)).runs[0].results).toMatchObject([{
      ruleId: "upstash-redis-rest-token",
      locations: [
        { physicalLocation: { artifactLocation: { uri: "a.env" }, region: { startLine: 2 } }, message: { text: "VITE_PAYMENT" } },
        { physicalLocation: { artifactLocation: { uri: "a.env" }, region: { startLine: 3 } }, message: { text: "NEXT_PUBLIC_PAYMENT" } },
        { physicalLocation: { artifactLocation: { uri: "a.env" }, region: { startLine: 1 } }, message: { text: "PRIVATE_SETTING" } },
        { physicalLocation: { artifactLocation: { uri: "z.env" }, region: { startLine: 2 } }, message: { text: "UPSTASH_REDIS_REST_TOKEN" } },
        { physicalLocation: { artifactLocation: { uri: "z.env" }, region: { startLine: 1 } }, message: { text: "UPSTASH_REDIS_REST_URL" } },
      ],
    }]);
  });

  it("annotates the public AWS secret ahead of its public access key ID", () => {
    const value = FAKE.awsSecretKey();
    const report = scanFiles([
      {
        file: "a.env",
        content: `VITE_AWS_ACCESS_KEY_ID=${FAKE.awsAccessKeyId()}\nVITE_AWS_SECRET_ACCESS_KEY=${value}`,
      },
      { file: "b.env", content: `AWS_SECRET_ACCESS_KEY=${value}` },
    ]);

    expect(JSON.parse(formatSarif(report)).runs[0].results).toMatchObject([{
      ruleId: "aws-access-key-id",
      locations: [
        { physicalLocation: { artifactLocation: { uri: "a.env" }, region: { startLine: 2 } }, message: { text: "VITE_AWS_SECRET_ACCESS_KEY" } },
        { physicalLocation: { artifactLocation: { uri: "a.env" }, region: { startLine: 1 } }, message: { text: "VITE_AWS_ACCESS_KEY_ID" } },
        { physicalLocation: { artifactLocation: { uri: "b.env" }, region: { startLine: 1 } }, message: { text: "AWS_SECRET_ACCESS_KEY" } },
      ],
    }]);
  });

  it.each([
    {
      ruleId: "upstash-redis-rest-token",
      context: "UPSTASH_REDIS_REST_URL=https://fixture-redis.upstash.io",
      variable: "UPSTASH_REDIS_REST_TOKEN",
      value: FAKE.upstashRedisToken(),
    },
    {
      ruleId: "twilio-auth-token",
      context: `TWILIO_ACCOUNT_SID=${FAKE.twilioAccountSid()}`,
      variable: "TWILIO_AUTH_TOKEN",
      value: FAKE.twilioAuthToken(),
    },
  ])("lists the credential before its context for grouped $ruleId findings", ({ ruleId, context, variable, value }) => {
    const entry = `${variable}=${value}`;
    const report = scanFiles([
      { file: ".env", content: `${context}\n${entry}` },
      { file: ".env.local", content: `${context}\n${entry}` },
    ]);
    expect(JSON.parse(formatSarif(report)).runs[0].results).toMatchObject([{
      ruleId,
      locations: [
        { physicalLocation: { artifactLocation: { uri: ".env" }, region: { startLine: 2 } }, message: { text: variable } },
        { physicalLocation: { artifactLocation: { uri: ".env.local" }, region: { startLine: 2 } } },
        { physicalLocation: { artifactLocation: { uri: ".env" }, region: { startLine: 1 } } },
        { physicalLocation: { artifactLocation: { uri: ".env.local" }, region: { startLine: 1 } } },
      ],
    }]);
  });

  it.each([true, false])("points paired Twilio findings at the auth token (SID first: %s)", (sidFirst) => {
    const sid = FAKE.twilioAccountSid();
    const token = FAKE.twilioAuthToken();
    const entries = [`TWILIO_ACCOUNT_SID=${sid}`, `TWILIO_AUTH_TOKEN=${token}`];
    const report = scanFiles([{
      file: ".env",
      content: (sidFirst ? entries : entries.reverse()).join("\n"),
    }]);
    expect(report.findings[0]?.line).toBe(1);
    const output = formatSarif(report);
    expect(output).not.toContain(sid);
    expect(output).not.toContain(token);
    expect(JSON.parse(output).runs[0].results).toMatchObject([{
      ruleId: "twilio-auth-token",
      locations: [{
        physicalLocation: {
          artifactLocation: { uri: ".env" },
          region: { startLine: sidFirst ? 2 : 1 },
        },
      }],
      relatedLocations: [{
        physicalLocation: {
          artifactLocation: { uri: ".env" },
          region: { startLine: sidFirst ? 1 : 2 },
        },
      }],
    }]);
  });
});
