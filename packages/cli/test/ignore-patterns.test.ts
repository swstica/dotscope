import { describe, expect, it } from "vitest";
import { scanEnv, shouldFail } from "@dotscope/core";
import { FAKE } from "../../core/test/fixtures.js";
import { matchesIgnore, parseIgnoreFile } from "../src/ignore-patterns.js";

describe(".dotscopeignore matching", () => {
  const finding = { id: "stripe-test-secret", variables: ["DEMO_TOKEN"] };

  it("parses comments, blank lines, whitespace and scoped variable globs", () => {
    const patterns = parseIgnoreFile(
      "# fixture\r\n\r\n OTHER_KEY # inline\r\n stripe-test-secret : DEMO_*\r\n :IGNORED\r\nmissing-glob:"
    );
    expect(patterns).toEqual([
      { glob: "OTHER_KEY" },
      { ruleId: "stripe-test-secret", glob: "DEMO_*" },
    ]);
    expect(matchesIgnore(finding, patterns)).toBe(true);
    expect(matchesIgnore({ ...finding, id: "stripe-live-secret" }, patterns)).toBe(false);
    expect(matchesIgnore({ ...finding, variables: ["demo_token"] }, patterns)).toBe(false);
    expect(matchesIgnore({ ...finding, variables: ["OTHER_KEY"] }, patterns)).toBe(true);
    expect(matchesIgnore({ ...finding, variables: ["OTHER_KEY_SUFFIX"] }, patterns)).toBe(false);
  });

  it("matches variable globs case-sensitively, including character classes", () => {
    const patterns = parseIgnoreFile("DEMO_[A-Z]*");
    expect(matchesIgnore(finding, patterns)).toBe(true);
    expect(matchesIgnore({ ...finding, variables: ["demo_TOKEN"] }, patterns)).toBe(false);
    expect(matchesIgnore({ ...finding, variables: ["DEMO_tOKEN"] }, patterns)).toBe(false);
  });

  it("matches hidden file names and relative path globs without matching outside the ignore directory", () => {
    expect(matchesIgnore(finding, parseIgnoreFile(".env.*"), "app/.env.demo")).toBe(true);
    const patterns = parseIgnoreFile("apps/**/.env.demo\n./test.env");
    expect(matchesIgnore(finding, patterns, "apps/demo/.env.demo")).toBe(true);
    expect(matchesIgnore(finding, patterns, "test.env")).toBe(true);
    expect(matchesIgnore(finding, patterns, "other/.env.demo")).toBe(false);
    expect(matchesIgnore(finding, patterns, "../apps/demo/.env.demo")).toBe(false);
    expect(matchesIgnore(finding, parseIgnoreFile("DEMO_*"), "DEMO_ENV")).toBe(true);
    expect(matchesIgnore({ ...finding, variables: ["TOKEN"] }, parseIgnoreFile("DEMO_*"), "DEMO_ENV")).toBe(false);
  });

  it("matches dot-prefixed file and directory segments with file globs", () => {
    const patterns = parseIgnoreFile("fixtures/**");
    expect(matchesIgnore(finding, patterns, "fixtures/.env.demo")).toBe(true);
    expect(matchesIgnore(finding, patterns, "fixtures/.nested/.env.demo")).toBe(true);
    expect(matchesIgnore(finding, patterns, "other/.env.demo")).toBe(false);
  });

  it("counts a merged finding once and keeps it visible unless every variable is matched", () => {
    const content = [
      `AWS_ACCESS_KEY_ID=${FAKE.awsAccessKeyId()}`,
      `AWS_SECRET_ACCESS_KEY=${FAKE.awsSecretKey()}`,
    ].join("\n");
    const scan = (ignoreFile: string) => {
      const patterns = parseIgnoreFile(ignoreFile);
      return scanEnv(content, ".env", { ignore: (result) => matchesIgnore(result, patterns) });
    };
    const partial = scan("AWS_ACCESS_KEY_ID");
    expect(partial.summary).toMatchObject({ totalFindings: 1, suppressedFindings: 0 });
    expect(shouldFail(partial, "high")).toBe(true);
    const suppressed = scan("AWS_*\nAWS_ACCESS_KEY_ID");
    expect(suppressed.findings).toEqual([]);
    expect(suppressed.summary).toMatchObject({
      totalEntries: 2,
      totalFindings: 0,
      suppressedFindings: 1,
      highestSeverity: null,
      counts: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
    });
    expect(shouldFail(suppressed, "high")).toBe(false);
  });
});
