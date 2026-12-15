import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import type { ScanReport } from "@dotscope/core";
import { FAKE } from "../../core/test/fixtures.js";
import { runCli } from "../src/index.js";

let dir: string;
const fakeToken = FAKE.githubClassicPat();

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "dotscope-ignore-test-"));
  mkdirSync(join(dir, ".git"));
});

afterEach(() => {
  rmSync(dir, { recursive: true, force: true });
});

function run(args: string[] = [], cwd = dir) {
  let out = "";
  let err = "";
  const code = runCli(args, {
    cwd,
    stdout: (s) => { out += s; },
    stderr: (s) => { err += s; },
    isTTY: false,
  });
  return { code, out, err };
}

describe("CLI finding suppression", () => {
  it("uses surviving aliases in a file whose directly detected copy is suppressed", () => {
    const value = FAKE.awsSecretKey();
    writeFileSync(join(dir, ".env"), `AWS_SECRET_ACCESS_KEY=${value}\nVITE_PAYMENT=${value}\n`);
    writeFileSync(join(dir, ".env.local"), `AWS_SECRET_IGNORED=${value}\nPAYMENT_SETTING=${value}\n`);
    writeFileSync(join(dir, ".dotscopeignore"), "aws-secret-access-key:AWS_SECRET_IGNORED\n");

    const files = [".env", ".env.local"];
    for (const order of [files, [...files].reverse()]) {
      const { code, out } = run(["--json", "--fail-on", "critical", ...order]);
      expect(code).toBe(1);
      const report: ScanReport = JSON.parse(out);
      expect(report.summary).toMatchObject({
        suppressedFindings: 1, totalFindings: 1, highestSeverity: "critical", publicExposures: 1,
      });
      expect(report.findings[0]?.locations).toEqual([
        { file: ".env", variable: "AWS_SECRET_ACCESS_KEY", line: 1 },
        { file: ".env", variable: "VITE_PAYMENT", line: 2 },
        { file: ".env.local", variable: "PAYMENT_SETTING", line: 2 },
      ]);
    }
  });

  it.each([".env.local", "aws-secret-access-key:PAYMENT_SETTING"])("does not activate a local alias when the only external copy is ignored by %s", (pattern) => {
    const value = FAKE.awsSecretKey();
    writeFileSync(join(dir, ".env"), `AWS_SECRET_ACCESS_KEY=${value}\nVITE_PAYMENT=${value}\n`);
    writeFileSync(join(dir, ".env.local"), `PAYMENT_SETTING=${value}\n`);
    writeFileSync(join(dir, ".dotscopeignore"), pattern + "\n");

    const { code, out } = run(["--json", "--fail-on", "critical"]);
    expect(code).toBe(0);
    const report: ScanReport = JSON.parse(out);
    expect(report.summary).toMatchObject({
      suppressedFindings: 1, totalFindings: 1, highestSeverity: "high", publicExposures: 0,
    });
    expect(report.findings[0]?.variable).toBe("AWS_SECRET_ACCESS_KEY");
    expect(report.findings[0]).not.toHaveProperty("locations");
  });

  it("applies the same rule-scoped suppression to an alias regardless of file order", () => {
    const value = FAKE.awsSecretKey();
    writeFileSync(join(dir, ".env.aws"), `AWS_SECRET_ACCESS_KEY=${value}\n`);
    writeFileSync(join(dir, ".env.generic"), `COPY_TOKEN=${value}\n`);
    writeFileSync(join(dir, ".env.alias"), `DISPLAY_SETTING=${value}\n`);
    writeFileSync(join(dir, ".dotscopeignore"), "aws-secret-access-key:DISPLAY_SETTING\n");

    const files = [".env.aws", ".env.generic", ".env.alias"];
    for (const order of [files, [...files].reverse()]) {
      const { out } = run(["--json", ...order]);
      const report: ScanReport = JSON.parse(out);
      expect(report.summary.suppressedFindings).toBe(1);
      expect(report.findings[0]?.locations).toEqual([
        { file: ".env.aws", variable: "AWS_SECRET_ACCESS_KEY", line: 1 },
        { file: ".env.generic", variable: "COPY_TOKEN", line: 1 },
      ]);
    }
  });

  it("groups only unsuppressed occurrences in table, JSON and SARIF", () => {
    writeFileSync(join(dir, ".env"), `SERVER_TOKEN=${fakeToken}\nVITE_SUPPRESSED=${fakeToken}\n`);
    writeFileSync(join(dir, ".env.local"), `# Synthetic fixture\nLOCAL_TOKEN=${fakeToken}\n`);
    writeFileSync(join(dir, ".env.production"), `NEXT_PUBLIC_SUPPRESSED=${fakeToken}\n`);
    writeFileSync(join(dir, ".dotscopeignore"), "github-classic-pat:VITE_SUPPRESSED\n.env.production\n");

    const table = run(["--no-color", "--fail-on", "critical"]);
    const json = run(["--format", "json", "--fail-on", "critical"]);
    const sarif = run(["--format", "sarif", "--fail-on", "critical"]);
    const digest = createHash("sha256").update(fakeToken, "utf16le").digest("hex");
    for (const { code, out, err } of [table, json, sarif]) {
      expect(code).toBe(0);
      expect(err).toBe("");
      for (const omitted of [fakeToken, digest, "VITE_SUPPRESSED", "NEXT_PUBLIC_SUPPRESSED"]) {
        expect(out).not.toContain(omitted);
      }
    }
    expect(table.out).toContain("Suppressed findings: 2");
    expect(table.out).toContain(".env:1  SERVER_TOKEN");
    expect(table.out).toContain(".env.local:2  LOCAL_TOKEN");
    const report: ScanReport = JSON.parse(json.out);
    expect(report.summary).toMatchObject({
      totalFindings: 1, suppressedFindings: 2, highestSeverity: "high",
    });
    expect(report.findings[0]?.locations).toEqual([
      { file: ".env", variable: "SERVER_TOKEN", line: 1 },
      { file: ".env.local", variable: "LOCAL_TOKEN", line: 2 },
    ]);
    const sarifReport = JSON.parse(sarif.out);
    expect(sarifReport.version).toBe("2.1.0");
    expect(sarifReport.runs[0].results).toMatchObject([{
      ruleId: "github-classic-pat",
      locations: [
        { physicalLocation: { artifactLocation: { uri: ".env" }, region: { startLine: 1 } }, message: { text: "SERVER_TOKEN" } },
        { physicalLocation: { artifactLocation: { uri: ".env.local" }, region: { startLine: 2 } }, message: { text: "LOCAL_TOKEN" } },
      ],
    }]);

    const unfiltered = run(["--json", "--no-ignore", "--fail-on", "critical"]);
    expect(unfiltered.code).toBe(1);
    expect(JSON.parse(unfiltered.out)).toMatchObject({
      summary: { totalFindings: 1, suppressedFindings: 0, highestSeverity: "critical" },
    });
    expect(JSON.parse(unfiltered.out).findings[0].locations).toHaveLength(4);
  });

  it("discovers the default file, reports suppressions in both formats and excludes them from the exit code", () => {
    writeFileSync(join(dir, ".env"), `DEMO_TOKEN=${fakeToken}\n`);
    writeFileSync(join(dir, ".dotscopeignore"), "# Intentional fixture\n\ngithub-classic-pat:DEMO_*\n");

    const table = run();
    const json = run(["--json"]);
    for (const result of [table, json]) {
      expect(result.code).toBe(0);
      expect(result.err).toBe("");
      expect(result.out).not.toContain(fakeToken);
      expect(result.out).not.toContain("DEMO_TOKEN");
    }
    expect(table.out).toContain("Suppressed findings: 1");
    expect(table.out).toContain("No unsuppressed findings.");
    const report: ScanReport = JSON.parse(json.out);
    expect(report.findings).toEqual([]);
    expect(report.summary).toMatchObject({ totalEntries: 1, totalFindings: 0, suppressedFindings: 1 });
  });

  it("excludes ignored files and variables from SARIF results and rules", () => {
    const visible = FAKE.stripeTestSecret();
    const suppressed = FAKE.stripeLiveSecret();
    writeFileSync(join(dir, ".env"), `DEMO_STRIPE=${suppressed}\nVISIBLE_TEST=${visible}\n`);
    writeFileSync(join(dir, ".env.ignored"), `GITHUB_TOKEN=${fakeToken}\n`);
    writeFileSync(join(dir, ".dotscopeignore"), "stripe-live-secret:DEMO_*\n.env.ignored\n");

    const { code, out, err } = run(["--format", "sarif"]);
    expect(code).toBe(0);
    expect(err).toBe("");
    for (const value of [visible, suppressed, fakeToken, ".env.ignored"]) {
      expect(out).not.toContain(value);
    }
    const sarif = JSON.parse(out);
    expect(sarif.version).toBe("2.1.0");
    const { tool, results } = sarif.runs[0];
    expect(tool.driver.rules.map(({ id }: { id: string }) => id)).toEqual(["stripe-test-secret"]);
    expect(results).toMatchObject([{
      ruleId: "stripe-test-secret",
      locations: [{
        physicalLocation: {
          artifactLocation: { uri: ".env" },
          region: { startLine: 2 },
        },
      }],
    }]);
  });

  it("finds project-root globs from nested scans and prefers per-directory ignore files", () => {
    const app = join(dir, "app");
    const other = join(dir, "other");
    for (const folder of [app, other]) {
      mkdirSync(folder);
      writeFileSync(join(folder, ".env.demo"), `DEMO_TOKEN=${fakeToken}\n`);
    }
    writeFileSync(join(dir, ".dotscopeignore"), "**/.env.demo\n");
    const nested = run(["--json"], app);
    expect(nested.code).toBe(0);
    expect(JSON.parse(nested.out).summary.suppressedFindings).toBe(1);

    writeFileSync(join(app, ".dotscopeignore"), "KEEP_VISIBLE\n");
    const multi = run(["--json", "app/.env.demo", "other/.env.demo"]);
    expect(multi.code).toBe(1);
    const report: ScanReport = JSON.parse(multi.out);
    expect(report.findings.map(({ file }) => file)).toEqual(["app/.env.demo"]);
    expect(report.summary.suppressedFindings).toBe(1);
  });

  it("selects an explicit file instead of defaults and allows bypassing all ignore reads", () => {
    writeFileSync(join(dir, ".env"), `DEMO_TOKEN=${fakeToken}\n`);
    writeFileSync(join(dir, ".dotscopeignore"), "DEMO_TOKEN\n");
    writeFileSync(join(dir, "custom.ignore"), "stripe-live-secret:DEMO_TOKEN\n");
    const explicit = run(["--json", "--ignore-file", "custom.ignore"]);
    expect(explicit.code).toBe(1);
    expect(JSON.parse(explicit.out).summary.suppressedFindings).toBe(0);

    writeFileSync(join(dir, "custom.ignore"), "DEMO_TOKEN\n");
    expect(run(["--ignore-file", "custom.ignore"]).out).toContain("Suppressed findings: 1");
    const bypass = run(["--json", "--no-ignore", "--ignore-file", "missing.ignore"]);
    expect(bypass.code).toBe(1);
    expect(bypass.err).toBe("");
    expect(JSON.parse(bypass.out).summary.suppressedFindings).toBe(0);

    const missing = run(["--ignore-file", "missing.ignore"]);
    expect(missing.code).toBe(2);
    expect(missing.err).toContain("could not read ignore file");
    expect(missing.err).toContain("ENOENT");
    expect(missing.out).toBe("");
  });
});
