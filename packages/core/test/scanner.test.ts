import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { scanFiles } from "../src/scanner.js";
import { FAKE } from "./fixtures.js";

describe("cross-file duplicate findings", () => {
  it.each([["PAYMENT_SETTING", "high"], ["NEXT_PUBLIC_PAYMENT", "critical"]])(
    "groups both Upstash REST pair locations with %s",
    (alias, severity) => {
      const value = FAKE.upstashRedisToken();
      const report = scanFiles([
        {
          file: ".env",
          content: `UPSTASH_REDIS_REST_URL=https://fixture-redis.upstash.io\nUPSTASH_REDIS_REST_TOKEN=${value}\nCACHE_TOKEN=${value}`,
        },
        { file: ".env.local", content: `${alias}=${value}` },
      ]);
      const aliasLocation = { file: ".env.local", variable: alias, line: 1 };
      expect(report.findings).toMatchObject([{
        id: "upstash-redis-rest-token", severity, publicExposure: severity === "critical",
        locations: [
          ...(severity === "critical" ? [aliasLocation] : []),
          { file: ".env", variable: "UPSTASH_REDIS_REST_TOKEN", line: 2 },
          { file: ".env", variable: "CACHE_TOKEN", line: 3 },
          ...(severity === "high" ? [aliasLocation] : []),
          { file: ".env", variable: "UPSTASH_REDIS_REST_URL", line: 1 },
        ],
      }]);
      expect(JSON.stringify(report)).not.toContain(value);
    }
  );

  it.each(["VITE_", "NEXT_PUBLIC_"])("groups all exact matches and keeps the %s exposure", (prefix) => {
    const token = FAKE.githubClassicPat();
    const other = token.replace("0", "1");
    const report = scanFiles([
      { file: ".env.production", content: `${prefix}TOKEN="${token}"` },
      { file: ".env", content: `GITHUB_TOKEN=${token}\nOTHER_TOKEN=${other}\nCOPY_TOKEN=${token}` },
    ]);

    expect(report.summary).toMatchObject({
      totalFindings: 2, publicExposures: 1, highestSeverity: "critical",
    });
    expect(report.findings[0]).toMatchObject({
      file: ".env.production",
      variable: `${prefix}TOKEN`,
      severity: "critical",
      baseSeverity: "high",
      publicExposure: true,
      locations: [
        { file: ".env.production", variable: `${prefix}TOKEN`, line: 1 },
        { file: ".env", variable: "GITHUB_TOKEN", line: 1 },
        { file: ".env", variable: "COPY_TOKEN", line: 3 },
      ],
    });
    expect(report.findings[1]?.redactedValue).toBe(report.findings[0]?.redactedValue);
    expect(report.findings[1]).not.toHaveProperty("locations");
    const output = JSON.stringify(report);
    expect(output).not.toContain(token);
    expect(output).not.toContain(other);
    expect(output).not.toContain(createHash("sha256").update(token, "utf16le").digest("hex"));
  });

  it("finds a cross-file public alias that would not be detected on its own", () => {
    const value = FAKE.awsSecretKey();
    const report = scanFiles([
      { file: ".env", content: `AWS_SECRET_ACCESS_KEY=${value}` },
      { file: ".env.local", content: `VITE_SETTING=${value}` },
    ]);
    expect(report.findings).toHaveLength(1);
    expect(report.findings[0]).toMatchObject({
      id: "aws-secret-access-key",
      severity: "critical",
      locations: [
        { file: ".env.local", variable: "VITE_SETTING", line: 1 },
        { file: ".env", variable: "AWS_SECRET_ACCESS_KEY", line: 1 },
      ],
    });
  });

  it.each(["PAYMENT_TOKEN", "PAYMENT_SETTING"])("includes a public alias beside the original detection when %s occurs in another file", (variable) => {
    const value = FAKE.awsSecretKey();
    const original = { file: "a.env", content: `AWS_SECRET_ACCESS_KEY=${value}\nVITE_PAYMENT=${value}` };
    const duplicate = { file: "b.env", content: `${variable}=${value}` };

    for (const files of [[original, duplicate], [duplicate, original]]) {
      const { findings } = scanFiles(files);
      expect(findings).toHaveLength(1);
      expect(findings[0]).toMatchObject({
        severity: "critical",
        publicExposure: true,
        locations: [
          { file: "a.env", variable: "VITE_PAYMENT", line: 2 },
          { file: "a.env", variable: "AWS_SECRET_ACCESS_KEY", line: 1 },
          { file: "b.env", variable, line: 1 },
        ],
      });
    }
  });

  it("does not group a public alias with a directly detected value confined to one file", () => {
    const value = FAKE.awsSecretKey();
    const original = { file: "a.env", content: `AWS_SECRET_ACCESS_KEY=${value}\nVITE_PAYMENT=${value}` };
    const unrelated = { file: "b.env", content: "SETTING=demo" };
    for (const files of [[original], [original, unrelated]]) {
      const { findings } = scanFiles(files);
      expect(findings).toHaveLength(1);
      expect(findings[0]).toMatchObject({
        variable: "AWS_SECRET_ACCESS_KEY",
        severity: "high",
        publicExposure: false,
      });
      expect(findings[0]).not.toHaveProperty("locations");
    }
  });

  it("keeps paired credential locations and groups by the secret half", () => {
    const value = FAKE.awsSecretKey();
    const report = scanFiles([
      { file: ".env", content: `AWS_SECRET_ACCESS_KEY=${value}\nAWS_ACCESS_KEY_ID=${FAKE.awsAccessKeyId()}` },
      { file: ".env.local", content: `AWS_SECRET_ACCESS_KEY=${value}` },
    ]);
    expect(report.findings).toHaveLength(1);
    expect(report.findings[0]?.locations).toEqual([
      { file: ".env", variable: "AWS_SECRET_ACCESS_KEY", line: 1 },
      { file: ".env.local", variable: "AWS_SECRET_ACCESS_KEY", line: 1 },
      { file: ".env", variable: "AWS_ACCESS_KEY_ID", line: 2 },
    ]);
  });

  it("leaves same-file duplicates and publishable values as separate findings", () => {
    const secret = FAKE.githubClassicPat();
    const publishable = FAKE.stripePublishableLive();
    const report = scanFiles([
      { file: ".env", content: `TOKEN=${secret}\nCOPY=${secret}\nPUBLIC=${publishable}` },
      { file: ".env.local", content: `PUBLIC=${publishable}` },
    ]);
    expect(report.findings).toHaveLength(4);
    expect(report.findings.every((finding) => finding.locations === undefined)).toBe(true);
  });
});
