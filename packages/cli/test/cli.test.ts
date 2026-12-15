import { execFileSync, spawnSync } from "node:child_process";
import { copyFileSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { FAKE } from "../../core/test/fixtures.js";
import { runCli } from "../src/index.js";

const FIXED_NOW_MS = Date.UTC(2026, 11, 9, 0, 0, 0);
const FIXED_SCANNED_AT = "2026-12-09T00:00:00.000Z";

const tempDirs: string[] = [];

function createTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "dotscope-test-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) rmSync(dir, { recursive: true, force: true });
  }
});

describe("dotscope CLI", () => {
  it("renders deterministic table and JSON snapshots without leaking raw secrets", () => {
    const dir = createTempDir();
    const stripeLive = FAKE.stripeLiveSecret();
    const ghPat = FAKE.githubClassicPat();
    const stripeTest = FAKE.stripeTestSecret();
    const stripePub = FAKE.stripePublishableLive();
    const dbUrl = "postgres://postgres:SuperSecret99@db.example.com:5432/prod";

    writeFileSync(
      join(dir, ".env"),
      [
        `STRIPE_SECRET_KEY=${stripeLive}`,
        `GITHUB_TOKEN=${ghPat}`,
        `VITE_STRIPE_TEST=${stripeTest}`,
        `NEXT_PUBLIC_STRIPE_KEY=${stripePub}`,
        `DATABASE_URL=${dbUrl}`,
      ].join("\n") + "\n",
      "utf8"
    );

    let tableOut = "";
    let tableErr = "";
    const tableCode = runCli(["--no-color", ".env"], {
      cwd: dir,
      stdout: (s) => (tableOut += s),
      stderr: (s) => (tableErr += s),
      isTTY: false,
      nowMs: FIXED_NOW_MS,
      scannedAt: FIXED_SCANNED_AT,
    });

    expect(tableCode).toBe(1);
    expect(tableErr).toBe("");
    for (const secret of [stripeLive, ghPat, stripeTest, "SuperSecret99"]) {
      expect(tableOut).not.toContain(secret);
    }
    expect(tableOut).toMatchSnapshot("cli-table-output");

    let jsonOut = "";
    const jsonCode = runCli(["--json", ".env"], {
      cwd: dir,
      stdout: (s) => (jsonOut += s),
      stderr: () => {},
      isTTY: false,
      nowMs: FIXED_NOW_MS,
      scannedAt: FIXED_SCANNED_AT,
    });

    expect(jsonCode).toBe(1);
    for (const secret of [stripeLive, ghPat, stripeTest, "SuperSecret99"]) {
      expect(jsonOut).not.toContain(secret);
    }
    const parsed = JSON.parse(jsonOut);
    expect(parsed.summary).toEqual({
      totalEntries: 5,
      totalFindings: 5,
      suppressedFindings: 0,
      counts: { critical: 3, high: 1, medium: 0, low: 0, info: 1 },
      highestSeverity: "critical",
      publicExposures: 1,
    });
    expect(parsed).toMatchSnapshot("cli-json-output");
  });

  it("respects --fail-on exit codes and skips .env.example on auto-discovery", () => {
    const dir = createTempDir();
    writeFileSync(join(dir, ".env.example"), `STRIPE_KEY=${FAKE.stripeLiveSecret()}\n`);
    writeFileSync(join(dir, ".env"), `STRIPE_TEST=${FAKE.stripeTestSecret()}\n`);

    let out = "";
    // Default --fail-on is high; .env only has a low finding -> exit 0
    expect(
      runCli([], {
        cwd: dir,
        stdout: (s) => (out += s),
        stderr: () => {},
        isTTY: false,
      })
    ).toBe(0);
    expect(out).not.toContain(".env.example");

    // --fail-on low -> exit 1
    expect(
      runCli(["--fail-on", "low"], {
        cwd: dir,
        stdout: () => {},
        stderr: () => {},
        isTTY: false,
      })
    ).toBe(1);

    // --fail-on none -> exit 0
    expect(
      runCli(["--fail-on", "none"], {
        cwd: dir,
        stdout: () => {},
        stderr: () => {},
        isTTY: false,
      })
    ).toBe(0);
  });

  it("accepts explicit table and JSON formats and rejects unknown formats", () => {
    const dir = createTempDir();
    writeFileSync(join(dir, ".env"), "MODE=test\n");
    const run = (...args: string[]) => {
      let stdout = "";
      let stderr = "";
      const code = runCli(args, {
        cwd: dir,
        stdout: (s) => (stdout += s),
        stderr: (s) => (stderr += s),
        isTTY: false,
      });
      return { code, stdout, stderr };
    };
    expect(run("--format", "table", "--json").stdout).toBe(run().stdout);
    expect(JSON.parse(run("--format", "json").stdout).summary.totalFindings).toBe(0);
    expect(run("--format", "other")).toEqual({
      code: 2,
      stdout: "",
      stderr: expect.stringContaining("invalid --format"),
    });
  });

  it("returns exit code 2 for invalid flags or missing files", () => {
    const dir = createTempDir();
    let err = "";
    expect(
      runCli(["--fail-on", "bogus"], {
        cwd: dir,
        stdout: () => {},
        stderr: (s) => (err += s),
      })
    ).toBe(2);
    expect(err).toContain("invalid --fail-on");

    err = "";
    expect(
      runCli(["does-not-exist.env"], {
        cwd: dir,
        stdout: () => {},
        stderr: (s) => (err += s),
      })
    ).toBe(2);
    expect(err).toContain("could not read");
  });

  it("executes the root package's bundled CLI without workspace dependencies", () => {
    const dir = createTempDir();
    const envPath = join(dir, ".env");
    writeFileSync(
      envPath,
      [
        `NEXT_PUBLIC_STRIPE_KEY=${FAKE.stripePublishableLive()}`,
        `STRIPE_TEST_KEY=${FAKE.stripeTestSecret()}`,
      ].join("\n") + "\n"
    );

    const manifest = JSON.parse(readFileSync(resolve(process.cwd(), "package.json"), "utf8"));
    const binPath = join(dir, "dotscope.mjs");
    copyFileSync(resolve(process.cwd(), manifest.bin.dotscope), binPath);
    const stdout = execFileSync(process.execPath, [binPath, "--json", envPath], {
      encoding: "utf8",
    });
    const report = JSON.parse(stdout);
    expect(report.summary.totalFindings).toBe(2);
    expect(report.summary.highestSeverity).toBe("low");
  });

  it("emits only SARIF on stdout from the bundled CLI and puts parse warnings on stderr", () => {
    const dir = createTempDir();
    const fakeSecret = FAKE.githubClassicPat();
    writeFileSync(join(dir, ".env"), `malformed line\nGITHUB_TOKEN=${fakeSecret}\n`);
    const manifest = JSON.parse(readFileSync(resolve(process.cwd(), "package.json"), "utf8"));
    const binPath = resolve(process.cwd(), manifest.bin.dotscope);
    const result = spawnSync(process.execPath, [binPath, "--format", "sarif"], {
      cwd: dir,
      encoding: "utf8",
    });
    expect(result.status).toBe(1);
    expect(result.stderr).toContain("line 1: Skipping malformed line");
    expect(result.stdout).not.toContain(fakeSecret);
    expect(result.stderr).not.toContain(fakeSecret);
    const sarif = JSON.parse(result.stdout);
    expect(sarif.version).toBe("2.1.0");
    expect(sarif.runs[0].tool.driver.rules).toMatchObject([{ id: "github-classic-pat" }]);
    expect(sarif.runs[0].results).toMatchObject([{
      ruleId: "github-classic-pat",
      level: "error",
      message: { text: expect.stringContaining("Value omitted.") },
      locations: [{
        physicalLocation: {
          artifactLocation: { uri: ".env" },
          region: { startLine: 2 },
        },
      }],
    }]);
  });

  it.each(["table", "json", "sarif"])("reports new providers without leaking values in %s output", (format) => {
    const dir = createTempDir();
    const credentials = [
      ["RESEND_API_KEY", FAKE.resendApiKey(), "resend-api-key", "re_…5678"],
      ["UPSTASH_REDIS_REST_TOKEN", FAKE.upstashRedisToken(), "upstash-redis-rest-token", "AX00…abc="],
      ["QSTASH_TOKEN", FAKE.upstashQstashToken(), "upstash-qstash-token", `eyJVc2VySUQiOi…${FAKE.upstashQstashToken().slice(-4)}`],
      ["UPSTASH_VECTOR_REST_TOKEN", FAKE.upstashVectorToken(), "upstash-vector-rest-token", "AAEF…xyz="],
      ["X_BEARER_TOKEN", FAKE.xBearerToken(), "x-bearer-token", `${"A".repeat(22)}…abcd`],
      ["TWITTER_API_KEY", FAKE.xApiKey(), "x-api-key", "0000…abcd"],
      ["GEMINI_API_KEY", FAKE.googleAuthorizationKey(), "google-authorization-key", "AQ.…AbCd"],
      ["RAZORPAY_KEY_SECRET", FAKE.razorpayKeySecret(), "razorpay-key-secret", "0000…abcd"],
      ["PAYPAL_ACCESS_TOKEN", FAKE.paypalAccessToken(), "paypal-access-token", "A21AA…abcd"],
      ["PADDLE_API_KEY", FAKE.paddleApiKey("live"), "paddle-live-api-key", "pdl_live_apikey_…_abc"],
      ["LEMONSQUEEZY_API_KEY", FAKE.lemonSqueezyApiKey(), "lemonsqueezy-api-key", "eyJ…abcd"],
      ["CLERK_SECRET_KEY", FAKE.clerkSecretKey(), "clerk-secret-key", "sk_live_…abcd"],
      ["CLOUDFLARE_API_TOKEN", FAKE.cloudflareToken("cfut"), "cloudflare-api-token", "cfut_…abcd"],
      ["SENTRY_AUTH_TOKEN", FAKE.sentryOrgToken("sntrys"), "sentry-org-token", "sntrys_…abcd"],
      ["POSTHOG_PERSONAL_API_KEY", FAKE.posthogPersonalKey(), "posthog-personal-api-key", "phx_…abcd"],
      ["LINEAR_API_KEY", FAKE.linearApiKey(), "linear-api-key", "lin_api_…abcd"],
    ] as const;
    writeFileSync(join(dir, ".env"), [
      "UPSTASH_REDIS_REST_URL=https://fixture-redis.upstash.io",
      ...credentials.map(([name, value]) => `${name}=${value}`),
    ].join("\n") + "\n");

    const manifest = JSON.parse(readFileSync(resolve(process.cwd(), "package.json"), "utf8"));
    const binPath = resolve(process.cwd(), manifest.bin.dotscope);
    const result = spawnSync(process.execPath, [binPath, "--no-color", "--format", format, ".env"], {
      cwd: dir,
      encoding: "utf8",
    });
    expect(result.status).toBe(1);
    expect(result.stderr).toBe("");
    for (const [, value, , fingerprint] of credentials) {
      expect(result.stdout).not.toContain(value);
      if (format === "sarif") {
        expect(result.stdout).not.toContain(fingerprint);
      } else {
        expect(result.stdout).toContain(fingerprint);
      }
    }
    expect(result.stdout).not.toContain("fixture-redis.upstash.io");

    const ids = credentials.map(([, , id]) => id).sort();
    if (format === "json") {
      const report = JSON.parse(result.stdout);
      expect(report.findings.map(({ id }: { id: string }) => id).sort()).toEqual(ids);
      expect(report.findings.find(({ id }: { id: string }) => id === "upstash-redis-rest-token")).toMatchObject({
        variables: ["UPSTASH_REDIS_REST_URL", "UPSTASH_REDIS_REST_TOKEN"],
        line: 3,
      });
    } else if (format === "sarif") {
      const sarif = JSON.parse(result.stdout);
      expect(sarif.runs[0].results.map(({ ruleId }: { ruleId: string }) => ruleId).sort()).toEqual(ids);
      expect(sarif.runs[0].results.find(({ ruleId }: { ruleId: string }) => ruleId === "upstash-redis-rest-token")).toMatchObject({
        locations: [{ physicalLocation: { region: { startLine: 3 } } }],
      });
    } else {
      expect(result.stdout).toContain("UPSTASH_REDIS_REST_URL + UPSTASH_REDIS_REST_TOKEN");
      expect(result.stdout).toContain("Safe scope:");
    }
  });

  it("strips ANSI escape sequences from untrusted JWT claims in table output", () => {
    const dir = createTempDir();
    const evilJwt =
      Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url") +
      "." +
      Buffer.from(
        JSON.stringify({ role: "admin", iss: "\x1b[31mFAKE_ISSUER\x1b[0m" })
      ).toString("base64url") +
      ".FakeSig0000000000000000000000";
    writeFileSync(join(dir, ".env"), `AUTH_TOKEN=${evilJwt}\n`, "utf8");

    let out = "";
    runCli(["--no-color", ".env"], {
      cwd: dir,
      stdout: (s) => (out += s),
      stderr: () => {},
      isTTY: false,
      nowMs: FIXED_NOW_MS,
      scannedAt: FIXED_SCANNED_AT,
    });
    expect(out).not.toContain("\x1b[");
    expect(out).toContain("FAKE_ISSUER");
  });

  it("strips terminal escape sequences injected via connection-string query username in fixSteps", () => {
    const dir = createTempDir();
    // Percent-encoded OSC 52 clipboard sequence in query `user` param
    const evilDbUrl =
      "postgres://db.example.com:5432/prod?user=%1B%5D52%3Bc%3BdGVzdA%3D%3D%07admin&password=SuperSecretValue999";
    writeFileSync(join(dir, ".env"), `DATABASE_URL=${evilDbUrl}\n`, "utf8");

    let out = "";
    runCli(["--no-color", ".env"], {
      cwd: dir,
      stdout: (s) => (out += s),
      stderr: () => {},
      isTTY: false,
      nowMs: FIXED_NOW_MS,
      scannedAt: FIXED_SCANNED_AT,
    });
    expect(out).not.toContain("\x1b");
    expect(out).not.toContain("\x07");
    expect(out).not.toContain("SuperSecretValue999");
  });
});
