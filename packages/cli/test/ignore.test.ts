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
