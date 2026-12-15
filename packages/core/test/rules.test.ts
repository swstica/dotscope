import { describe, expect, it } from "vitest";
import { PROVIDER_RULES, scanEnv, scanFiles, shouldFail } from "../src/index.js";
import { FAKE, makeJwt } from "./fixtures.js";

describe("provider rules metadata", () => {
  it("ensures every rule has documentation, verification date, and scope advice", () => {
    for (const rule of PROVIDER_RULES) {
      expect(rule.id).toBeTruthy();
      expect(rule.provider).toBeTruthy();
      expect(rule.impact.length).toBeGreaterThan(20);
      expect(rule.smallestSafeScope.length).toBeGreaterThan(15);
      expect(rule.fixSteps.length).toBeGreaterThanOrEqual(1);
      expect(rule.docUrl).toMatch(/^https:\/\//);
      expect(rule.lastVerified).toMatch(/^\d{4}-\d{2}-\d{2}$/);
    }
  });
});

describe("Resend, Upstash, X, and Google authorization keys", () => {
  it.each([
    ["MAIL_KEY", FAKE.resendApiKey(), "resend-api-key", "Resend", "high", "re_…5678", "Sending access"],
    ["UPSTASH_REDIS_REST_TOKEN", FAKE.upstashRedisToken(), "upstash-redis-rest-token", "Upstash", "high", "AX00…abc=", "Redis ACL"],
    ["QUEUE_CREDENTIAL", FAKE.upstashQstashToken(), "upstash-qstash-token", "Upstash", "high",
      `eyJVc2VySUQiOi…${FAKE.upstashQstashToken().slice(-4)}`, "Read-only token"],
    ["UPSTASH_VECTOR_REST_TOKEN", FAKE.upstashVectorToken(), "upstash-vector-rest-token", "Upstash", "high", "AAEF…xyz=", "Read Only token"],
    ["SOCIAL_TOKEN", FAKE.xBearerToken(), "x-bearer-token", "X / Twitter", "medium", `${"A".repeat(22)}…abcd`, "app-only access"],
    ["TWITTER_API_KEY", FAKE.xApiKey(), "x-api-key", "X / Twitter", "low", "0000…abcd", "Read only"],
    ["X_API_KEY_SECRET", FAKE.xApiKeySecret(), "x-api-key-secret", "X / Twitter", "high", "0000…abcd", "OAuth 2.0 with PKCE"],
    ["TWITTER_ACCESS_TOKEN", FAKE.xAccessToken(), "x-user-access-token", "X / Twitter", "high", "0000…abcd", "tweet.read"],
    ["GOOGLE_API_KEY", FAKE.googleAuthorizationKey(), "google-authorization-key", "Google / Firebase", "high", "AQ.…AbCd", "dedicated service account"],
  ])("detects %s with an appropriate fingerprint and scoped advice", (key, value, id, provider, severity, fingerprint, scope) => {
    const report = scanEnv(`${key}=${value}`, ".env");
    expect(report.findings).toMatchObject([{
      id, provider, severity, redactedValue: fingerprint, secretClass: "secret",
      smallestSafeScope: expect.stringContaining(scope),
      notes: [expect.stringContaining("Exact scopes cannot be read offline")],
    }]);
    expect(JSON.stringify(report)).not.toContain(value);
  });

  it.each([
    ["UPSTASH_REDIS_REST", "fixture-redis.upstash.io", FAKE.upstashRedisToken(), "upstash-redis-rest-token"],
    ["QSTASH", "qstash-eu-central-1.upstash.io", FAKE.upstashQstashToken(), "upstash-qstash-token"],
    ["UPSTASH_VECTOR_REST", "fixture-vector.upstash.io", FAKE.upstashVectorToken(), "upstash-vector-rest-token"],
  ])("pairs %s only with its REST URL, keeping the token line and fingerprint", (prefix, host, value, id) => {
    const url = `${prefix}_URL`;
    const token = `${prefix}_TOKEN`;
    const report = scanEnv(`${token}=${value}\n${url}=https://${host}\n`, ".env");
    expect(report.findings).toMatchObject([{
      id, line: 1, variable: `${url} + ${token}`, variables: [url, token],
      notes: expect.arrayContaining(["Paired with Upstash REST URL on line 2."]),
    }]);
    expect(JSON.stringify(report)).not.toContain(host);
  });

  it("does not pair cross-file, ambiguous, wrong-product, or lookalike REST URLs", () => {
    const token = `UPSTASH_REDIS_REST_TOKEN=${FAKE.upstashRedisToken()}`;
    const url = "UPSTASH_REDIS_REST_URL=https://fixture-redis.upstash.io";
    const splitFiles = scanFiles([{ file: ".env", content: token }, { file: ".env.local", content: url }]);
    for (const report of [
      splitFiles,
      scanEnv(`${url}\n${url}\n${token}`),
      scanEnv(`${url}.example.com\n${token}`),
      scanEnv(`${url.replace("fixture-redis", "fixture-vector")}\n${token}`),
    ]) {
      expect(report.findings).toMatchObject([{ variables: ["UPSTASH_REDIS_REST_TOKEN"] }]);
    }
    expect(scanEnv(url).findings).toEqual([]);
  });

  it.each([
    ["KV_REST_API_TOKEN", "KV_REST_API_URL"],
    ["KV_REST_API_READ_ONLY_TOKEN", "KV_REST_API_URL"],
    ["UPSTASH_REDIS_REST_READ_ONLY_TOKEN", "UPSTASH_REDIS_REST_URL"],
  ])("detects %s with or without the matching REST URL %s", (token, url) => {
    const entry = `${token}=${FAKE.upstashRedisToken()}`;
    const finding = {
      id: "upstash-redis-rest-token",
      severity: "high",
      smallestSafeScope: expect.stringContaining("Use a Read Only token"),
    };
    expect(scanEnv(entry).findings).toMatchObject([{ ...finding, variables: [token] }]);
    expect(scanEnv(`${url}=https://fixture-redis.upstash.io\n${entry}`).findings).toMatchObject([
      { ...finding, variables: [url, token], line: 2 },
    ]);
  });

  it("escalates a public Upstash token even when paired", () => {
    const report = scanEnv([
      "NEXT_PUBLIC_UPSTASH_REDIS_REST_URL=https://fixture-redis.upstash.io",
      `NEXT_PUBLIC_UPSTASH_REDIS_REST_TOKEN=${FAKE.upstashRedisToken()}`,
    ].join("\n"));
    expect(report.findings).toMatchObject([{
      id: "upstash-redis-rest-token", severity: "critical", baseSeverity: "high", publicExposure: true, line: 2,
    }]);
  });

  it("does not assign provider rules to lookalikes or unlabeled opaque values", () => {
    const report = scanEnv([
      "LABEL=AQ.average_response_time",
      "DISPLAY=re_33333333_short",
      "QSTASH_TOKEN=your_token_here",
      `APP_ID=${FAKE.xApiKey()}`,
      `REDIS_TOKEN=${FAKE.upstashRedisToken()}`,
      `VECTOR_TOKEN=${FAKE.upstashVectorToken()}`,
    ].join("\n"));
    expect(report.findings).toEqual([]);
  });

  it.each([
    ["UPSTASH_REDIS_REST_TOKEN", "your_upstash_redis_rest_token"],
    ["KV_REST_API_TOKEN", "my_vercel_kv_rest_api_token"],
    ["KV_REST_API_READ_ONLY_TOKEN", "your_vercel_kv_read_only_token"],
    ["QSTASH_TOKEN", "your_qstash_token_goes_here"],
    ["UPSTASH_VECTOR_REST_TOKEN", "example_upstash_vector_rest_token"],
  ])("ignores the placeholder value for %s", (key, value) => {
    expect(scanEnv(`${key}=${value}`).findings).toEqual([]);
  });
});

describe("payment and developer provider rules", () => {
  it.each([
    ["RAZORPAY_KEY_ID", FAKE.razorpayKeyId(), "razorpay-key-id", "info", "rzp_live_…0000"],
    ["RAZORPAY_KEY_SECRET", FAKE.razorpayKeySecret(), "razorpay-key-secret", "high", "0000…abcd"],
    ["PAYPAL_ACCESS_TOKEN", FAKE.paypalAccessToken(), "paypal-access-token", "high", "A21AA…abcd"],
    ["BILLING_API_KEY", FAKE.paddleApiKey("live"), "paddle-live-api-key", "high", "pdl_live_apikey_…_abc"],
    ["BILLING_API_KEY", FAKE.paddleApiKey("sdbx"), "paddle-sandbox-api-key", "low", "pdl_sdbx_apikey_…_abc"],
    ["NEXT_PUBLIC_PADDLE_CLIENT_TOKEN", FAKE.paddleClientToken(), "paddle-client-token", "info", "live…abcd"],
    ["LEMON_SQUEEZY_API_KEY", FAKE.lemonSqueezyApiKey(), "lemonsqueezy-api-key", "high", "eyJ…abcd"],
    ["CLERK_SECRET_KEY", FAKE.clerkSecretKey(), "clerk-secret-key", "high", "sk_live_…abcd"],
    ["NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY", FAKE.clerkPublishableKey(), "clerk-publishable-key", "info",
      `pk_test_…${FAKE.clerkPublishableKey().slice(-4)}`],
    ["GLOBAL_KEY", FAKE.cloudflareToken("cfk"), "cloudflare-global-api-key", "critical", "cfk_…abcd"],
    ["USER_TOKEN", FAKE.cloudflareToken("cfut"), "cloudflare-api-token", "high", "cfut_…abcd"],
    ["ACCOUNT_TOKEN", FAKE.cloudflareToken("cfat"), "cloudflare-api-token", "high", "cfat_…abcd"],
    ["AUTH_TOKEN", FAKE.sentryPersonalToken(), "sentry-personal-token", "high", "sntryu_…abcd"],
    ["AUTH_TOKEN", FAKE.sentryOrgToken("sntrys"), "sentry-org-token", "high", "sntrys_…abcd"],
    ["AUTH_TOKEN", FAKE.sentryOrgToken("sntrym"), "sentry-org-token", "high", "sntrym_…abcd"],
    ["POSTHOG_PERSONAL_API_KEY", FAKE.posthogPersonalKey(), "posthog-personal-api-key", "high", "phx_…abcd"],
    ["NEXT_PUBLIC_POSTHOG_KEY", FAKE.posthogProjectToken(), "posthog-project-token", "info", "phc_…abcd"],
    ["LINEAR_KEY", FAKE.linearApiKey(), "linear-api-key", "high", "lin_api_…abcd"],
    ["LINEAR_TOKEN", FAKE.linearOAuthToken(), "linear-oauth-token", "high", "lin_oauth_…abcd"],
  ])("detects %s without revealing its value", (key, value, id, severity, fingerprint) => {
    const report = scanEnv(`${key}=${value}`, ".env");
    expect(report.findings).toMatchObject([{
      id,
      severity,
      redactedValue: fingerprint,
      secretClass: severity === "info" ? "publishable" : "secret",
      publicExposure: false,
    }]);
    expect(JSON.stringify(report)).not.toContain(value);
  });

  it("disambiguates Clerk keys from Stripe and Paddle tokens from ordinary config", () => {
    const report = scanEnv([
      `STRIPE_SECRET_KEY=${FAKE.clerkSecretKey()}`,
      `NEXT_PUBLIC_STRIPE_KEY=${FAKE.stripePublishableLive()}`,
      `BUILD_LABEL=${FAKE.paddleClientToken()}`,
      `AUTH_TOKEN=${FAKE.lemonSqueezyApiKey()}`,
    ].join("\n"));
    const ids = report.findings.map(({ id }) => id);
    expect(ids).toContain("stripe-live-secret");
    expect(ids).toContain("stripe-publishable");
    expect(ids).not.toContain("clerk-secret-key");
    expect(ids).not.toContain("clerk-publishable-key");
    expect(ids).not.toContain("paddle-client-token");
    expect(ids).not.toContain("lemonsqueezy-api-key");
  });

  it("keeps expired Lemon Squeezy keys below the default gate and explains why", () => {
    const nowMs = Date.UTC(2026, 11, 15);
    const expiredKey = FAKE.lemonSqueezyApiKey(nowMs / 1000 - 1);
    const report = scanEnv(`LEMONSQUEEZY_API_KEY=${expiredKey}`, ".env", { nowMs });
    expect(report.findings).toMatchObject([{
      id: "lemonsqueezy-api-key",
      severity: "low",
      baseSeverity: "low",
      notes: expect.arrayContaining(["JWT appears expired based on its exp claim."]),
    }]);
    expect(shouldFail(report, "high")).toBe(false);
  });

  it("leaves placeholders and Sentry DSNs alone and uses generic rules for other formats", () => {
    const otherJwt = makeJwt({ aud: "example", exp: 2015360000 }).replace(/\.[^.]+$/, "." + "0".repeat(512));
    const report = scanEnv([
      "RAZORPAY_KEY_SECRET=yourrazorpaykeysecretabc",
      "PADDLE_API_KEY=pdl_live_apikey_short",
      "SENTRY_DSN=https://00000000000000000000000000000000@o0.ingest.sentry.io/1",
      `LEMONSQUEEZY_API_KEY=${otherJwt}`,
    ].join("\n"), ".env", { nowMs: Date.UTC(2033, 8, 1) });
    expect(report.findings).toMatchObject([
      { id: "heuristic-generic-secret", variable: "PADDLE_API_KEY" },
      { id: "generic-jwt", variable: "LEMONSQUEEZY_API_KEY" },
    ]);
  });
});

describe("top-10 provider rules — positive and negative fixtures", () => {
  const positiveCases: Array<{
    name: string;
    env: string;
    expectedId: string;
    expectedProvider: string;
    expectedSeverity: string;
    rawSecret: string;
  }> = [
    {
      name: "Stripe live secret",
      env: `STRIPE_SECRET_KEY=${FAKE.stripeLiveSecret()}`,
      expectedId: "stripe-live-secret",
      expectedProvider: "Stripe",
      expectedSeverity: "critical",
      rawSecret: FAKE.stripeLiveSecret(),
    },
    {
      name: "Stripe live restricted",
      env: `STRIPE_KEY=${FAKE.stripeLiveRestricted()}`,
      expectedId: "stripe-live-restricted",
      expectedProvider: "Stripe",
      expectedSeverity: "medium",
      rawSecret: FAKE.stripeLiveRestricted(),
    },
    {
      name: "Stripe test secret",
      env: `STRIPE_KEY=${FAKE.stripeTestSecret()}`,
      expectedId: "stripe-test-secret",
      expectedProvider: "Stripe",
      expectedSeverity: "low",
      rawSecret: FAKE.stripeTestSecret(),
    },
    {
      name: "Stripe publishable key",
      env: `NEXT_PUBLIC_STRIPE_KEY=${FAKE.stripePublishableLive()}`,
      expectedId: "stripe-publishable",
      expectedProvider: "Stripe",
      expectedSeverity: "info",
      rawSecret: FAKE.stripePublishableLive(),
    },
    {
      name: "GitHub classic PAT",
      env: `GITHUB_TOKEN=${FAKE.githubClassicPat()}`,
      expectedId: "github-classic-pat",
      expectedProvider: "GitHub",
      expectedSeverity: "high",
      rawSecret: FAKE.githubClassicPat(),
    },
    {
      name: "GitHub fine-grained PAT",
      env: `GH_TOKEN=${FAKE.githubFineGrainedPat()}`,
      expectedId: "github-fine-grained-pat",
      expectedProvider: "GitHub",
      expectedSeverity: "medium",
      rawSecret: FAKE.githubFineGrainedPat(),
    },
    {
      name: "GitHub OAuth token",
      env: `GH_OAUTH=${FAKE.githubOauth()}`,
      expectedId: "github-oauth-token",
      expectedProvider: "GitHub",
      expectedSeverity: "medium",
      rawSecret: FAKE.githubOauth(),
    },
    {
      name: "GitHub App token",
      env: `GH_APP=${FAKE.githubAppServer()}`,
      expectedId: "github-app-token",
      expectedProvider: "GitHub",
      expectedSeverity: "medium",
      rawSecret: FAKE.githubAppServer(),
    },
    {
      name: "AWS long-term IAM key",
      env: `AWS_ACCESS_KEY_ID=${FAKE.awsAccessKeyId()}`,
      expectedId: "aws-access-key-id",
      expectedProvider: "AWS",
      expectedSeverity: "high",
      rawSecret: FAKE.awsAccessKeyId(),
    },
    {
      name: "AWS STS temporary key",
      env: `AWS_ACCESS_KEY_ID=${FAKE.awsStsKeyId()}`,
      expectedId: "aws-sts-access-key-id",
      expectedProvider: "AWS",
      expectedSeverity: "medium",
      rawSecret: FAKE.awsStsKeyId(),
    },
    {
      name: "OpenAI admin key",
      env: `OPENAI_ADMIN_KEY=${FAKE.openaiAdmin()}`,
      expectedId: "openai-admin-key",
      expectedProvider: "OpenAI",
      expectedSeverity: "critical",
      rawSecret: FAKE.openaiAdmin(),
    },
    {
      name: "OpenAI project key",
      env: `OPENAI_API_KEY=${FAKE.openaiProject()}`,
      expectedId: "openai-project-key",
      expectedProvider: "OpenAI",
      expectedSeverity: "high",
      rawSecret: FAKE.openaiProject(),
    },
    {
      name: "OpenAI service account key",
      env: `OPENAI_API_KEY=${FAKE.openaiSvcAcct()}`,
      expectedId: "openai-service-account-key",
      expectedProvider: "OpenAI",
      expectedSeverity: "high",
      rawSecret: FAKE.openaiSvcAcct(),
    },
    {
      name: "OpenAI legacy key",
      env: `OPENAI_API_KEY=${FAKE.openaiLegacy()}`,
      expectedId: "openai-legacy-key",
      expectedProvider: "OpenAI",
      expectedSeverity: "high",
      rawSecret: FAKE.openaiLegacy(),
    },
    {
      name: "Anthropic admin key",
      env: `ANTHROPIC_ADMIN_KEY=${FAKE.anthropicAdmin()}`,
      expectedId: "anthropic-admin-key",
      expectedProvider: "Anthropic",
      expectedSeverity: "critical",
      rawSecret: FAKE.anthropicAdmin(),
    },
    {
      name: "Anthropic API key",
      env: `ANTHROPIC_API_KEY=${FAKE.anthropicApi()}`,
      expectedId: "anthropic-api-key",
      expectedProvider: "Anthropic",
      expectedSeverity: "high",
      rawSecret: FAKE.anthropicApi(),
    },
    {
      name: "Supabase secret key",
      env: `SUPABASE_SECRET_KEY=${FAKE.supabaseSecret()}`,
      expectedId: "supabase-secret-key",
      expectedProvider: "Supabase",
      expectedSeverity: "critical",
      rawSecret: FAKE.supabaseSecret(),
    },
    {
      name: "Supabase publishable key",
      env: `VITE_SUPABASE_KEY=${FAKE.supabasePublishable()}`,
      expectedId: "supabase-publishable-key",
      expectedProvider: "Supabase",
      expectedSeverity: "info",
      rawSecret: FAKE.supabasePublishable(),
    },
    {
      name: "Google / Firebase API key",
      env: `GOOGLE_MAPS_API_KEY=${FAKE.googleApiKey()}`,
      expectedId: "google-api-key",
      expectedProvider: "Google / Firebase",
      expectedSeverity: "medium",
      rawSecret: FAKE.googleApiKey(),
    },
    {
      name: "Slack user token",
      env: `SLACK_USER_TOKEN=${FAKE.slackUserToken()}`,
      expectedId: "slack-user-token",
      expectedProvider: "Slack",
      expectedSeverity: "high",
      rawSecret: FAKE.slackUserToken(),
    },
    {
      name: "Slack bot token",
      env: `SLACK_BOT_TOKEN=${FAKE.slackBotToken()}`,
      expectedId: "slack-bot-token",
      expectedProvider: "Slack",
      expectedSeverity: "medium",
      rawSecret: FAKE.slackBotToken(),
    },
    {
      name: "Slack app token",
      env: `SLACK_APP_TOKEN=${FAKE.slackAppToken()}`,
      expectedId: "slack-app-token",
      expectedProvider: "Slack",
      expectedSeverity: "medium",
      rawSecret: FAKE.slackAppToken(),
    },
    {
      name: "Twilio Account SID",
      env: `TWILIO_ACCOUNT_SID=${FAKE.twilioAccountSid()}`,
      expectedId: "twilio-account-sid",
      expectedProvider: "Twilio",
      expectedSeverity: "low",
      rawSecret: FAKE.twilioAccountSid(),
    },
    {
      name: "SendGrid API key",
      env: `SENDGRID_API_KEY=${FAKE.sendgridApiKey()}`,
      expectedId: "sendgrid-api-key",
      expectedProvider: "SendGrid",
      expectedSeverity: "high",
      rawSecret: FAKE.sendgridApiKey(),
    },
    {
      name: "PEM private key",
      env: `TLS_PRIVATE_KEY="${FAKE.pemPrivateKey()}"`,
      expectedId: "generic-pem-private-key",
      expectedProvider: "Generic",
      expectedSeverity: "critical",
      rawSecret: "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDummyKeyData==",
    },
  ];

  for (const tc of positiveCases) {
    it(`detects ${tc.name} and redacts raw secret`, () => {
      const report = scanEnv(tc.env, ".env");
      expect(report.findings).toHaveLength(1);
      const finding = report.findings[0]!;
      expect(finding.id).toBe(tc.expectedId);
      expect(finding.provider).toBe(tc.expectedProvider);
      expect(finding.severity).toBe(tc.expectedSeverity);
      expect(finding.redactedValue).not.toContain(tc.rawSecret);
    });
  }

  it("produces zero findings for benign config and placeholder values (negative fixtures)", () => {
    const benign = `
NODE_ENV=development
PORT=3000
APP_NAME=dotscope
STRIPE_SECRET_KEY=sk_live_short
GITHUB_TOKEN=your_token_here
OPENAI_API_KEY=sk-placeholder
AWS_REGION=us-east-1
DATABASE_URL=postgres://app@localhost:5432/dev
API_SECRET=changeme
FEATURE_FLAG_ENABLED=true
`;
    const report = scanEnv(benign, ".env");
    expect(report.findings).toHaveLength(0);
  });

  it("pairs AWS access key ID and secret access key regardless of order", () => {
    const env = `
AWS_SECRET_ACCESS_KEY=${FAKE.awsSecretKey()}
AWS_ACCESS_KEY_ID=${FAKE.awsAccessKeyId()}
`;
    const report = scanEnv(env, ".env");
    expect(report.findings).toHaveLength(1);
    expect(report.findings[0]?.variable).toBe("AWS_ACCESS_KEY_ID + AWS_SECRET_ACCESS_KEY");
    expect(report.findings[0]?.severity).toBe("high");
    expect(report.findings[0]?.confidence).toBe("certain");
  });

  it("pairs Twilio Account SID and Auth Token into a single high-severity finding without false public exposure", () => {
    const env = `
VITE_TWILIO_ACCOUNT_SID=${FAKE.twilioAccountSid()}
TWILIO_AUTH_TOKEN=${FAKE.twilioAuthToken()}
`;
    const report = scanEnv(env, ".env");
    expect(report.findings).toHaveLength(1);
    expect(report.findings[0]?.variable).toBe("VITE_TWILIO_ACCOUNT_SID + TWILIO_AUTH_TOKEN");
    expect(report.findings[0]?.severity).toBe("high");
    expect(report.findings[0]?.publicExposure).toBe(false);
  });

  it("does not pair Twilio API Key SID with master Auth Token and treats Firebase web keys as publishable", () => {
    const env = `
TWILIO_API_KEY_SID=${FAKE.twilioApiKeySid()}
TWILIO_ACCOUNT_SID=${FAKE.twilioAccountSid()}
TWILIO_AUTH_TOKEN=${FAKE.twilioAuthToken()}
VITE_FIREBASE_API_KEY=${FAKE.googleApiKey()}
`;
    const report = scanEnv(env, ".env");
    const byVar = new Map(report.findings.map((f) => [f.variable, f]));
    expect(byVar.get("TWILIO_ACCOUNT_SID + TWILIO_AUTH_TOKEN")?.severity).toBe("high");
    expect(byVar.get("TWILIO_API_KEY_SID")?.severity).toBe("medium");
    expect(byVar.get("VITE_FIREBASE_API_KEY")?.id).toBe("firebase-web-api-key");
    expect(byVar.get("VITE_FIREBASE_API_KEY")?.severity).toBe("info");
    expect(byVar.get("VITE_FIREBASE_API_KEY")?.publicExposure).toBe(false);
  });
});
