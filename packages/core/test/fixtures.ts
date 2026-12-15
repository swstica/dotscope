/**
 * Synthetic credential builders for tests.
 * Constructed programmatically so no literal strings in git match real secret-scanner patterns.
 */
function base64Url(obj: Record<string, unknown>): string {
  const json = JSON.stringify(obj);
  return Buffer.from(json, "utf8")
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

export function makeJwt(
  payload: Record<string, unknown>,
  header: Record<string, unknown> = { alg: "HS256", typ: "JWT" }
): string {
  const sig = "FakeSignatureSegment00000000000000000000000";
  return `${base64Url(header)}.${base64Url(payload)}.${sig}`;
}

export const FAKE = {
  stripeLiveSecret: () => ["sk", "live", "000000000000000000004f2a"].join("_"),
  stripeLiveRestricted: () => ["rk", "live", "000000000000000000009b1c"].join("_"),
  stripeTestSecret: () => ["sk", "test", "000000000000000000001a2b"].join("_"),
  stripeTestRestricted: () => ["rk", "test", "000000000000000000003c4d"].join("_"),
  stripePublishableLive: () => ["pk", "live", "000000000000000000007e8f"].join("_"),
  stripePublishableTest: () => ["pk", "test", "000000000000000000005a6b"].join("_"),

  githubClassicPat: () => ["ghp", "0".repeat(32) + "abcd"].join("_"),
  githubFineGrainedPat: () =>
    ["github", "pat", "0".repeat(22), "a".repeat(55) + "1234"].join("_"),
  githubOauth: () => ["gho", "1".repeat(32) + "efgh"].join("_"),
  githubAppUser: () => ["ghu", "2".repeat(32) + "ijkl"].join("_"),
  githubAppServer: () => ["ghs", "3".repeat(32) + "mnop"].join("_"),

  awsAccessKeyId: () => "AK" + "IA" + "0000000000001234",
  awsStsKeyId: () => "AS" + "IA" + "0000000000005678",
  awsSecretKey: () => "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789/+==",

  openaiAdmin: () => ["sk", "admin", "0".repeat(24) + "z9y8"].join("-"),
  openaiProject: () => ["sk", "proj", "0".repeat(24) + "a1b2"].join("-"),
  openaiSvcAcct: () => ["sk", "svcacct", "0".repeat(24) + "c3d4"].join("-"),
  openaiLegacy: () => ["sk", "0".repeat(32) + "e5f6"].join("-"),

  anthropicAdmin: () => ["sk", "ant", "admin01", "0".repeat(24) + "9x8y"].join("-"),
  anthropicApi: () => ["sk", "ant", "api03", "0".repeat(24) + "7w6v"].join("-"),

  supabaseSecret: () => ["sb", "secret", "0".repeat(24) + "5u4t"].join("_"),
  supabasePublishable: () => ["sb", "publishable", "0".repeat(24) + "3s2r"].join("_"),
  supabaseServiceRoleJwt: () =>
    makeJwt({
      iss: "supabase",
      ref: "demo-project-ref",
      role: "service_role",
      iat: 1700000000,
      exp: 2015360000,
    }),
  supabaseAnonJwt: () =>
    makeJwt({
      iss: "supabase",
      ref: "demo-project-ref",
      role: "anon",
      iat: 1700000000,
      exp: 2015360000,
    }),

  googleApiKey: () => "AI" + "za" + "0".repeat(31) + "AbCd",

  slackUserToken: () => ["xoxp", "0000000000", "0000000000", "fakeUserToken9999"].join("-"),
  slackBotToken: () => ["xoxb", "0000000000", "0000000000", "fakeBotToken8888"].join("-"),
  slackAppToken: () => ["xapp", "1", "A0000000000", "0000000000000", "fakeAppToken7777"].join("-"),

  twilioAccountSid: () => "AC" + "0".repeat(28) + "abcd",
  twilioApiKeySid: () => "SK" + "0".repeat(28) + "1234",
  twilioAuthToken: () => "a".repeat(28) + "ef01",

  sendgridApiKey: () => ["SG", "0".repeat(22), "a".repeat(39) + "9876"].join("."),

  resendApiKey: () => ["re", "2".repeat(8), "3".repeat(20) + "5678"].join("_"),
  upstashRedisToken: () => "AX" + "0".repeat(36) + "abc=",
  upstashQstashToken: () =>
    Buffer.from(JSON.stringify({ UserID: "00000000-0000-4000-8000-000000000000", Password: "fake".repeat(12) })).toString("base64"),
  upstashVectorToken: () => "AAEFMA" + "1".repeat(76) + "xyz=",
  xBearerToken: () => "A".repeat(22) + "0".repeat(40) + "%2F" + "1".repeat(33) + "abcd",
  xApiKey: () => "0".repeat(21) + "abcd",
  xApiKeySecret: () => "0".repeat(46) + "abcd",
  xAccessToken: () => "0".repeat(10) + "-" + "1".repeat(36) + "abcd",
  googleAuthorizationKey: () => ["AQ", "0".repeat(46) + "AbCd"].join("."),
  razorpayKeyId: () => ["rzp", "live", "0".repeat(14)].join("_"),
  razorpayKeySecret: () => "0".repeat(20) + "abcd",
  paypalAccessToken: () => "A21" + "AA" + "0".repeat(80) + "abcd",
  paddleApiKey: (mode: "live" | "sdbx") =>
    ["pdl", mode, "apikey", "0".repeat(26), "1".repeat(22), "abc"].join("_"),
  paddleClientToken: () => ["live", "0".repeat(23) + "abcd"].join("_"),
  lemonSqueezyApiKey: (exp = 2015360000) => [
    base64Url({ typ: "JWT", alg: "RS256" }),
    base64Url({ aud: "synthetic-app-id", exp }),
    "0".repeat(508) + "abcd",
  ].join("."),
  clerkSecretKey: () => ["sk", "live", "0".repeat(36) + "abcd"].join("_"),
  clerkPublishableKey: () => ["pk", "test", Buffer.from("synthetic.clerk.accounts.dev$").toString("base64")].join("_"),
  cloudflareToken: (kind: "cfk" | "cfut" | "cfat") =>
    [kind, "0".repeat(40) + "abcd"].join("_"),
  sentryPersonalToken: () => ["sntryu", "0".repeat(60) + "abcd"].join("_"),
  sentryOrgToken: (kind: "sntrys" | "sntrym") =>
    [kind, Buffer.from('{"org":"synthetic"}').toString("base64"), "0".repeat(39) + "abcd"].join("_"),
  posthogPersonalKey: () => ["phx", "2".repeat(44) + "abcd"].join("_"),
  posthogProjectToken: () => ["phc", "2".repeat(40) + "abcd"].join("_"),
  linearApiKey: () => ["lin", "api", "0".repeat(36) + "abcd"].join("_"),
  linearOAuthToken: () => ["lin", "oauth", "0".repeat(36) + "abcd"].join("_"),

  pemPrivateKey: () =>
    [
      "-----BEGIN " + "PRIVATE KEY-----",
      "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDummyKeyData==",
      "-----END " + "PRIVATE KEY-----",
    ].join("\n"),
};
