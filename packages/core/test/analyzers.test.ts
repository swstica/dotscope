import { describe, expect, it } from "vitest";
import { redactSecret, scanEnv } from "../src/index.js";
import { FAKE, makeJwt } from "./fixtures.js";

const FIXED_NOW_MS = Date.UTC(2026, 11, 9, 0, 0, 0);

describe("JWT analyzer", () => {
  it("flags Supabase service_role JWT as critical", () => {
    const token = FAKE.supabaseServiceRoleJwt();
    const report = scanEnv(`SUPABASE_SERVICE_ROLE_KEY=${token}`, ".env", {
      nowMs: FIXED_NOW_MS,
    });
    expect(report.findings).toHaveLength(1);
    expect(report.findings[0]?.id).toBe("supabase-service-role-jwt");
    expect(report.findings[0]?.severity).toBe("critical");
    expect(report.findings[0]?.jwt?.role).toBe("service_role");
    expect(report.findings[0]?.redactedValue).not.toContain(token);
  });

  it("marks Supabase anon JWT as info/publishable even under NEXT_PUBLIC_", () => {
    const token = FAKE.supabaseAnonJwt();
    const report = scanEnv(`NEXT_PUBLIC_SUPABASE_ANON_KEY=${token}`, ".env", {
      nowMs: FIXED_NOW_MS,
    });
    expect(report.findings).toHaveLength(1);
    expect(report.findings[0]?.id).toBe("supabase-anon-jwt");
    expect(report.findings[0]?.severity).toBe("info");
    expect(report.findings[0]?.publicExposure).toBe(false);
  });

  it("flags generic JWT with admin role or wildcard scope as critical", () => {
    const adminJwt = makeJwt({ sub: "u1", role: "admin", iss: "auth.example.com" });
    const wildcardJwt = makeJwt({ sub: "svc", scope: "read:users *", exp: 1800000000 });
    const report = scanEnv(
      `ADMIN_JWT=${adminJwt}\nSVC_JWT=${wildcardJwt}`,
      ".env",
      { nowMs: FIXED_NOW_MS }
    );
    expect(report.findings).toHaveLength(2);
    expect(report.findings[0]?.severity).toBe("critical");
    expect(report.findings[1]?.severity).toBe("critical");
  });

  it("flags static JWT without exp as high and expired JWT as low", () => {
    const noExp = makeJwt({ sub: "u1", iss: "api.example.com" });
    const expired = makeJwt({ sub: "u1", exp: 1600000000 });
    const report = scanEnv(`NO_EXP=${noExp}\nOLD_JWT=${expired}`, ".env", {
      nowMs: FIXED_NOW_MS,
    });
    expect(report.findings.find((f) => f.variable === "NO_EXP")?.severity).toBe("high");
    expect(report.findings.find((f) => f.variable === "OLD_JWT")?.severity).toBe("low");
  });
  it("omits raw JWT payload claims from JwtMetadata so sensitive custom claims are never serialized", () => {
    const jwt = makeJwt({
      sub: "u1",
      role: "admin",
      ssn: "123-45-6789",
      private_secret: "do-not-expose",
    });
    const report = scanEnv(`AUTH_JWT=${jwt}`, ".env", { nowMs: FIXED_NOW_MS });
    const serialized = JSON.stringify(report);
    expect(serialized).not.toContain("123-45-6789");
    expect(serialized).not.toContain("do-not-expose");
  });
});

describe("connection-string analyzer", () => {
  it("flags remote postgres superuser URL as critical and redacts password and sslpassword", () => {
    const url =
      "postgres://postgres:S3cur3P@ssw0rd!@db.prod.internal:5432/billing?sslmode=require&sslpassword=TlsKeyPass99";
    const report = scanEnv(`DATABASE_URL=${url}`, ".env");
    expect(report.findings).toHaveLength(1);
    const f = report.findings[0]!;
    expect(f.severity).toBe("critical");
    expect(f.connectionString?.isSuperuser).toBe(true);
    expect(f.redactedValue).toBe(
      "postgres://postgres:****@db.prod.internal:5432/billing?sslmode=require&sslpassword=****"
    );
    expect(f.redactedValue).not.toContain("S3cur3P@ssw0rd!");
    expect(f.redactedValue).not.toContain("TlsKeyPass99");
  });

  it("detects multi-host URLs, query-param passwords, IPv6 loopback, and malformed percent escapes", () => {
    const multiHost =
      "mongodb://app_rw:ReplicaPass1@node1.db.internal:27017,node2.db.internal:27017/prod";
    const queryPass =
      "postgres://postgres@db.prod.internal:5432/app?password=QueryPassword88";
    const ipv6Local = "postgres://postgres:localpass@[::1]:5432/dev";
    const malformedPct = "postgres://bad%ZZuser:Pass123@db.prod.internal:5432/app";

    const report = scanEnv(
      [
        `MONGO_URL=${multiHost}`,
        `PG_QUERY=${queryPass}`,
        `PG_IPV6=${ipv6Local}`,
        `PG_PCT=${malformedPct}`,
      ].join("\n"),
      ".env"
    );

    expect(report.findings).toHaveLength(4);
    const byVar = new Map(report.findings.map((f) => [f.variable, f]));
    expect(byVar.get("MONGO_URL")?.severity).toBe("high");
    expect(byVar.get("MONGO_URL")?.redactedValue).not.toContain("ReplicaPass1");
    expect(byVar.get("PG_QUERY")?.severity).toBe("critical");
    expect(byVar.get("PG_QUERY")?.redactedValue).not.toContain("QueryPassword88");
    expect(byVar.get("PG_IPV6")?.severity).toBe("low");
    expect(byVar.get("PG_PCT")?.severity).toBe("high");
  });

  it("flags remote non-superuser mongodb+srv URL as high", () => {
    const url = "mongodb+srv://app_rw:MyAppPass99@cluster0.example.net/prod";
    const report = scanEnv(`MONGO_URI=${url}`, ".env");
    expect(report.findings).toHaveLength(1);
    expect(report.findings[0]?.severity).toBe("high");
    expect(report.findings[0]?.connectionString?.isSuperuser).toBe(false);
    expect(report.findings[0]?.redactedValue).not.toContain("MyAppPass99");
  });

  it("downgrades localhost database URLs to low", () => {
    const report = scanEnv(
      "DATABASE_URL=postgres://postgres:localdev@localhost:5432/app_dev",
      ".env"
    );
    expect(report.findings).toHaveLength(1);
    expect(report.findings[0]?.severity).toBe("low");
  });
});

describe("public-prefix exposure analyzer", () => {
  it("escalates any secret-class value under VITE_ / NEXT_PUBLIC_ to critical", () => {
    const env = `
VITE_STRIPE_TEST=${FAKE.stripeTestSecret()}
NEXT_PUBLIC_SUPABASE_SERVICE=${FAKE.supabaseServiceRoleJwt()}
REACT_APP_OPENAI=${FAKE.openaiProject()}
EXPO_PUBLIC_SENDGRID=${FAKE.sendgridApiKey()}
PUBLIC_SLACK_BOT=${FAKE.slackBotToken()}
`;
    const report = scanEnv(env, ".env", { nowMs: FIXED_NOW_MS });
    expect(report.findings).toHaveLength(5);
    expect(report.summary.publicExposures).toBe(5);
    for (const f of report.findings) {
      expect(f.severity).toBe("critical");
      expect(f.publicExposure).toBe(true);
      expect(f.blastRadius).toContain("EXPOSED TO BROWSER");
    }
  });

  it("does not flag publishable keys under public prefixes as exposed", () => {
    const env = `
NEXT_PUBLIC_STRIPE_PUBLISHABLE=${FAKE.stripePublishableLive()}
VITE_SUPABASE_ANON=${FAKE.supabaseAnonJwt()}
`;
    const report = scanEnv(env, ".env", { nowMs: FIXED_NOW_MS });
    expect(report.findings).toHaveLength(2);
    expect(report.summary.publicExposures).toBe(0);
    for (const f of report.findings) {
      expect(f.severity).toBe("info");
      expect(f.publicExposure).toBe(false);
    }
  });
});

describe("heuristic analyzer & redactor", () => {
  it("detects high-entropy unknown secrets with secret-like names as likely", () => {
    const raw = "k9Qp2Lm8Vx4Zr7Nw1Bt6Yc3Df5Hj";
    const report = scanEnv(`INTERNAL_WEBHOOK_SECRET=${raw}`, ".env");
    expect(report.findings).toHaveLength(1);
    expect(report.findings[0]?.confidence).toBe("likely");
    expect(report.findings[0]?.severity).toBe("medium");
    expect(report.findings[0]?.redactedValue).not.toContain(raw);
  });

  it("redacts short and long secrets without exposing raw values", () => {
    expect(redactSecret("short123")).toBe("****");
    expect(redactSecret(FAKE.stripeLiveSecret())).toBe("sk_live_…4f2a");
    expect(redactSecret(FAKE.githubClassicPat())).toBe("ghp_…abcd");
  });
});
