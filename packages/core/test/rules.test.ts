import { describe, expect, it } from "vitest";
import { PROVIDER_RULES, scanEnv } from "../src/index.js";
import { FAKE } from "./fixtures.js";

describe("provider rules metadata", () => {
  it("ensures every rule has documentation, verification date, and scope advice", () => {
    for (const rule of PROVIDER_RULES) {
      expect(rule.id).toBeTruthy();
      expect(rule.provider).toBeTruthy();
      expect(rule.blastRadius.length).toBeGreaterThan(20);
      expect(rule.smallestSafeScope.length).toBeGreaterThan(15);
      expect(rule.fixSteps.length).toBeGreaterThanOrEqual(1);
      expect(rule.docUrl).toMatch(/^https:\/\//);
      expect(rule.lastVerified).toMatch(/^\d{4}-\d{2}-\d{2}$/);
    }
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
