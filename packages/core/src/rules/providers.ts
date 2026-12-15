import { isPlaceholder } from "../analyzers/heuristic.js";
import { decodeJwt } from "../analyzers/jwt.js";
import type { ProviderRule } from "../types.js";

const LAST_VERIFIED = "2026-12-09";

export const PROVIDER_RULES: readonly ProviderRule[] = [

  // Clerk uses the same sk_/pk_ prefixes as Stripe.
  {
    id: "clerk-secret-key",
    provider: "Clerk",
    keyType: "Backend API secret key (sk_live_ / sk_test_)",
    pattern: /^sk_(?:live|test)_[A-Za-z0-9_-]{24,}$/,
    keyNamePattern: /(?:^|_)CLERK_(?:API_)?SECRET_KEY$/i,
    severity: "high",
    confidence: "likely",
    secretClass: "secret",
    scopeReadableOffline: false,
    impact:
      "Can authenticate to a Clerk instance's Backend API and read or administer users and sessions in that instance.",
    smallestSafeScope:
      "Keep the secret server-side, use a separate development instance outside production, and give clients only the publishable key.",
    fixSteps: [
      "Rotate the secret for the affected instance and review recent administrative activity.",
    ],
    createKeyUrl: "https://dashboard.clerk.com/",
    revokeKeyUrl: "https://dashboard.clerk.com/",
    docUrl: "https://clerk.com/docs/guides/development/clerk-environment-variables",
    lastVerified: LAST_VERIFIED,
  },
  {
    id: "clerk-publishable-key",
    provider: "Clerk",
    keyType: "Publishable key (pk_live_ / pk_test_)",
    pattern: /^pk_(?:live|test)_[A-Za-z0-9+/_-]{12,}={0,2}$/,
    validator: (value) => {
      try {
        const host = atob(value.slice(8).replace(/-/g, "+").replace(/_/g, "/"));
        return /^(?:[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?\.)+[A-Za-z]{2,}\$$/.test(host);
      } catch {
        return false;
      }
    },
    severity: "info",
    confidence: "certain",
    secretClass: "publishable",
    scopeReadableOffline: true,
    impact:
      "Identifies the Clerk Frontend API host. It does not authorize administrative Backend API calls.",
    smallestSafeScope:
      "Use the publishable key for the intended Clerk instance in frontend code; retain the secret key only on the server.",
    fixSteps: [
      "Verify that the production frontend points at the intended Clerk instance.",
    ],
    createKeyUrl: "https://dashboard.clerk.com/",
    revokeKeyUrl: "https://dashboard.clerk.com/",
    docUrl: "https://clerk.com/docs/guides/how-clerk-works/overview",
    lastVerified: LAST_VERIFIED,
  },

  // 1. Stripe
  {
    id: "stripe-live-secret",
    provider: "Stripe",
    keyType: "Live secret key (sk_live_)",
    pattern: /^sk_live_[0-9a-zA-Z]{24,}$/,
    severity: "critical",
    confidence: "certain",
    secretClass: "secret",
    scopeReadableOffline: true,
    impact:
      "Full live Stripe account access: charge cards, issue refunds, read all customers and payouts, and modify billing settings.",
    smallestSafeScope:
      "Replace with a Stripe restricted key (rk_live_) scoped only to the exact resources your app calls (for example, Checkout Sessions: write, everything else None).",
    fixSteps: [
      "Open Stripe Dashboard -> Developers -> API keys -> Create restricted key.",
      "Grant only the minimum resource permissions your server needs (e.g., Checkout Sessions: write).",
      "Update your server .env with the new rk_live_ key and verify requests succeed.",
      "Roll or delete the unrestricted sk_live_ key once traffic has moved over.",
    ],
    createKeyUrl: "https://dashboard.stripe.com/apikeys/create",
    revokeKeyUrl: "https://dashboard.stripe.com/apikeys",
    docUrl: "https://docs.stripe.com/keys",
    lastVerified: LAST_VERIFIED,
  },
  {
    id: "stripe-live-restricted",
    provider: "Stripe",
    keyType: "Live restricted key (rk_live_)",
    pattern: /^rk_live_[0-9a-zA-Z]{24,}$/,
    severity: "medium",
    confidence: "certain",
    secretClass: "secret",
    scopeReadableOffline: false,
    impact:
      "Scoped live Stripe API access. Exact permissions are not encoded in the key format, so the impact depends on what was granted in Stripe.",
    smallestSafeScope:
      "Audit the restricted key in Stripe and remove any write permissions your app does not actively call.",
    fixSteps: [
      "Open Stripe Dashboard -> Developers -> API keys and inspect this restricted key's permissions.",
      "Set unused resources (especially Refunds, Payouts, and Customers) to None.",
      "Rotate the key immediately if it was ever committed to git or exposed in logs.",
    ],
    createKeyUrl: "https://dashboard.stripe.com/apikeys/create",
    revokeKeyUrl: "https://dashboard.stripe.com/apikeys",
    docUrl: "https://docs.stripe.com/keys#limit-access",
    lastVerified: LAST_VERIFIED,
  },
  {
    id: "stripe-test-secret",
    provider: "Stripe",
    keyType: "Test secret key (sk_test_)",
    pattern: /^sk_test_[0-9a-zA-Z]{24,}$/,
    severity: "low",
    confidence: "certain",
    secretClass: "secret",
    scopeReadableOffline: true,
    impact:
      "Full access to Stripe test mode data (cannot charge real cards, but can read/modify test customers, webhooks, and test fixtures).",
    smallestSafeScope:
      "Keep out of client bundles and git history; use a test restricted key (rk_test_) if shared across developers.",
    fixSteps: [
      "Ensure this key is only in local/staging server environments and never in frontend variables.",
      "Roll the test key in Stripe Dashboard if it leaked publicly.",
    ],
    createKeyUrl: "https://dashboard.stripe.com/test/apikeys",
    revokeKeyUrl: "https://dashboard.stripe.com/test/apikeys",
    docUrl: "https://docs.stripe.com/keys",
    lastVerified: LAST_VERIFIED,
  },
  {
    id: "stripe-test-restricted",
    provider: "Stripe",
    keyType: "Test restricted key (rk_test_)",
    pattern: /^rk_test_[0-9a-zA-Z]{24,}$/,
    severity: "low",
    confidence: "certain",
    secretClass: "secret",
    scopeReadableOffline: false,
    impact:
      "Scoped access to Stripe test mode only. Cannot move real money, though it should remain server-side.",
    smallestSafeScope: "Keep server-side and rotate if committed to a public repo.",
    fixSteps: [
      "Verify this key stays out of browser-exposed env variables.",
      "Delete unused test restricted keys in Stripe Dashboard.",
    ],
    createKeyUrl: "https://dashboard.stripe.com/test/apikeys",
    revokeKeyUrl: "https://dashboard.stripe.com/test/apikeys",
    docUrl: "https://docs.stripe.com/keys#limit-access",
    lastVerified: LAST_VERIFIED,
  },
  {
    id: "stripe-publishable",
    provider: "Stripe",
    keyType: "Publishable key (pk_)",
    pattern: /^pk_(live|test)_[0-9a-zA-Z]{24,}$/,
    severity: "info",
    confidence: "certain",
    secretClass: "publishable",
    scopeReadableOffline: true,
    impact:
      "Designed to be public in browser/mobile clients. Can only tokenize payment details and identify your Stripe account.",
    smallestSafeScope: "No change needed — publishable keys are safe in frontend env variables.",
    fixSteps: [
      "No rotation required; confirm no secret key (sk_live_ or rk_live_) is placed alongside it in public prefixes.",
    ],
    createKeyUrl: "https://dashboard.stripe.com/apikeys",
    revokeKeyUrl: "https://dashboard.stripe.com/apikeys",
    docUrl: "https://docs.stripe.com/keys",
    lastVerified: LAST_VERIFIED,
  },

  // 2. GitHub
  {
    id: "github-classic-pat",
    provider: "GitHub",
    keyType: "Classic personal access token (ghp_)",
    pattern: /^ghp_[A-Za-z0-9]{36,}$/,
    severity: "high",
    confidence: "certain",
    secretClass: "secret",
    scopeReadableOffline: false,
    impact:
      "Broad account-wide GitHub access across every repository the token owner can reach (often full repo read/write, workflow edits, or org admin).",
    smallestSafeScope:
      "Replace with a fine-grained PAT (github_pat_) or GitHub App installation token limited to one repository, read-only Contents, and a 90-day expiry.",
    fixSteps: [
      "Open GitHub Settings -> Developer settings -> Personal access tokens -> Fine-grained tokens.",
      "Select 'Only select repositories' and pick the single repo needed.",
      "Grant only the required permission (e.g., Contents: Read-only) and set an expiration date.",
      "Swap the token in .env and delete the classic ghp_ token.",
    ],
    createKeyUrl: "https://github.com/settings/personal-access-tokens/new",
    revokeKeyUrl: "https://github.com/settings/tokens",
    docUrl: "https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens",
    lastVerified: LAST_VERIFIED,
  },
  {
    id: "github-fine-grained-pat",
    provider: "GitHub",
    keyType: "Fine-grained personal access token (github_pat_)",
    pattern: /^github_pat_[A-Za-z0-9_]{30,}$/,
    severity: "medium",
    confidence: "certain",
    secretClass: "secret",
    scopeReadableOffline: false,
    impact:
      "Scoped GitHub token. Exact repositories and permissions are not readable offline, so verify it is limited to the intended repo.",
    smallestSafeScope:
      "Confirm single-repository scope, read-only where possible, and <= 90-day expiration.",
    fixSteps: [
      "Review the token's repository access and permissions in GitHub Settings.",
      "Prefer a short-lived GitHub App installation token or OIDC in CI instead of a user PAT.",
      "Revoke and regenerate immediately if leaked.",
    ],
    createKeyUrl: "https://github.com/settings/personal-access-tokens/new",
    revokeKeyUrl: "https://github.com/settings/personal-access-tokens",
    docUrl: "https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens",
    lastVerified: LAST_VERIFIED,
  },
  {
    id: "github-oauth-token",
    provider: "GitHub",
    keyType: "OAuth access token (gho_)",
    pattern: /^gho_[A-Za-z0-9]{36,}$/,
    severity: "medium",
    confidence: "certain",
    secretClass: "secret",
    scopeReadableOffline: false,
    impact:
      "Acts as the authorized GitHub user for all OAuth scopes granted to the OAuth App across their accessible repositories.",
    smallestSafeScope:
      "Replace with a fine-grained PAT or GitHub App token scoped to specific repositories.",
    fixSteps: [
      "Audit authorized OAuth apps in GitHub Settings -> Applications.",
      "Replace long-lived gho_ tokens in .env with repo-scoped GitHub App tokens.",
      "Revoke the OAuth authorization if the token was exposed.",
    ],
    createKeyUrl: "https://github.com/settings/apps",
    revokeKeyUrl: "https://github.com/settings/applications",
    docUrl: "https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/about-authentication-to-github#githubs-token-formats",
    lastVerified: LAST_VERIFIED,
  },
  {
    id: "github-app-token",
    provider: "GitHub",
    keyType: "GitHub App token (ghu_/ghs_)",
    pattern: /^gh[us]_[A-Za-z0-9]{36,}$/,
    severity: "medium",
    confidence: "certain",
    secretClass: "secret",
    scopeReadableOffline: false,
    impact:
      "GitHub App user-to-server or installation token with the app's configured permissions on installed repositories.",
    smallestSafeScope:
      "Generate short-lived installation tokens at runtime instead of storing them in .env files.",
    fixSteps: [
      "Verify the token is short-lived and not hardcoded in a static .env file.",
      "Review the GitHub App's permission set and remove unused write scopes.",
    ],
    createKeyUrl: "https://github.com/settings/apps",
    revokeKeyUrl: "https://github.com/settings/installations",
    docUrl: "https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/about-authentication-to-github#githubs-token-formats",
    lastVerified: LAST_VERIFIED,
  },

  // 3. AWS
  {
    id: "aws-access-key-id",
    provider: "AWS",
    keyType: "Long-term IAM access key ID (AKIA)",
    pattern: /^AKIA[0-9A-Z]{16}$/,
    severity: "high",
    confidence: "certain",
    secretClass: "secret",
    scopeReadableOffline: false,
    impact:
      "Long-lived AWS IAM credentials. Depending on attached policies (or root user), an attacker can read S3 buckets, spin up EC2/GPU instances, or take over the AWS account.",
    smallestSafeScope:
      "Use short-lived IAM roles (AWS SSO locally, OIDC in CI, instance/task roles in production) or an IAM user restricted to a single resource ARN.",
    fixSteps: [
      "Check which IAM user owns this key in AWS IAM Console -> Users -> Security credentials.",
      "Migrate local dev to `aws sso login` and CI to GitHub Actions OIDC (`aws-actions/configure-aws-credentials`).",
      "If a static key is unavoidable, attach a single least-privilege inline policy scoped to exact bucket/resource ARNs.",
      "Deactivate and delete the old AKIA key after migrating.",
    ],
    createKeyUrl: "https://console.aws.amazon.com/iam/home#/roles",
    revokeKeyUrl: "https://console.aws.amazon.com/iam/home#/users",
    docUrl: "https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_identifiers.html",
    lastVerified: LAST_VERIFIED,
    pairGroup: "aws",
    pairRole: "id",
  },
  {
    id: "aws-sts-access-key-id",
    provider: "AWS",
    keyType: "Temporary STS access key ID (ASIA)",
    pattern: /^ASIA[0-9A-Z]{16}$/,
    severity: "medium",
    confidence: "certain",
    secretClass: "secret",
    scopeReadableOffline: false,
    impact:
      "Temporary AWS STS session credential. Valid until session expiry (typically 1–12 hours) with the assumed role's permissions.",
    smallestSafeScope:
      "Avoid writing temporary STS credentials into .env files; inject them via AWS CLI profiles or role assumption at runtime.",
    fixSteps: [
      "Remove temporary ASIA keys from .env once the session expires.",
      "Use `aws sso login` or `AWS_PROFILE` instead of pasting STS credentials into .env.",
    ],
    createKeyUrl: "https://console.aws.amazon.com/iam/home#/roles",
    revokeKeyUrl: "https://console.aws.amazon.com/iam/home#/roles",
    docUrl: "https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_identifiers.html",
    lastVerified: LAST_VERIFIED,
    pairGroup: "aws",
    pairRole: "id",
  },
  {
    id: "aws-secret-access-key",
    provider: "AWS",
    keyType: "AWS secret access key",
    pattern: /^[A-Za-z0-9/+=]{40}$/,
    keyNamePattern: /AWS.*SECRET/i,
    severity: "high",
    confidence: "likely",
    secretClass: "secret",
    scopeReadableOffline: false,
    impact:
      "Secret half of an AWS IAM key pair. Combined with its access key ID, grants full programmatic access for that IAM principal.",
    smallestSafeScope:
      "Replace static IAM key pairs with short-lived IAM roles (SSO locally, OIDC in CI, IAM roles in prod).",
    fixSteps: [
      "Locate the paired IAM access key in AWS IAM Console.",
      "Switch to short-lived IAM roles or attach a minimal resource-scoped policy.",
      "Deactivate and delete the static key pair if exposed.",
    ],
    createKeyUrl: "https://console.aws.amazon.com/iam/home#/roles",
    revokeKeyUrl: "https://console.aws.amazon.com/iam/home#/users",
    docUrl: "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html",
    lastVerified: LAST_VERIFIED,
    pairGroup: "aws",
    pairRole: "secret",
  },

  // 4. OpenAI
  {
    id: "openai-admin-key",
    provider: "OpenAI",
    keyType: "Organization admin key (sk-admin-)",
    pattern: /^sk-admin-[A-Za-z0-9_-]{20,}$/,
    severity: "critical",
    confidence: "certain",
    secretClass: "secret",
    scopeReadableOffline: true,
    impact:
      "Full OpenAI organization administration: create/revoke API keys, manage members and projects, and view billing/audit logs.",
    smallestSafeScope:
      "Never store an admin key in an application .env. Use a project-scoped restricted key (sk-proj-) with only the model endpoints your app calls.",
    fixSteps: [
      "Create a project-scoped API key with Restricted permissions in OpenAI Platform.",
      "Enable only the specific endpoints needed (e.g., Model capabilities: Write) and set a monthly project spend limit.",
      "Remove sk-admin- from .env and revoke it in Organization -> Admin keys.",
    ],
    createKeyUrl: "https://platform.openai.com/api-keys",
    revokeKeyUrl: "https://platform.openai.com/settings/organization/admin-keys",
    docUrl: "https://platform.openai.com/docs/api-reference/authentication",
    lastVerified: LAST_VERIFIED,
  },
  {
    id: "openai-project-key",
    provider: "OpenAI",
    keyType: "Project API key (sk-proj-)",
    pattern: /^sk-proj-[A-Za-z0-9_-]{20,}$/,
    severity: "high",
    confidence: "certain",
    secretClass: "secret",
    scopeReadableOffline: false,
    impact:
      "Can make billable OpenAI API calls under this project, read/upload project files and assistants, and exhaust your monthly spend cap.",
    smallestSafeScope:
      "Set key permissions to Restricted (only required endpoints), enable a hard monthly budget limit on the project, and keep server-side only.",
    fixSteps: [
      "Open OpenAI Platform -> API keys and verify this key uses Restricted permissions instead of All.",
      "Set a low monthly budget cap in Project Settings -> Limits.",
      "Revoke and recreate the key if it was exposed.",
    ],
    createKeyUrl: "https://platform.openai.com/api-keys",
    revokeKeyUrl: "https://platform.openai.com/api-keys",
    docUrl: "https://platform.openai.com/docs/api-reference/authentication",
    lastVerified: LAST_VERIFIED,
  },
  {
    id: "openai-service-account-key",
    provider: "OpenAI",
    keyType: "Service account key (sk-svcacct-)",
    pattern: /^sk-svcacct-[A-Za-z0-9_-]{20,}$/,
    severity: "high",
    confidence: "certain",
    secretClass: "secret",
    scopeReadableOffline: false,
    impact:
      "Project service account credential able to call OpenAI APIs, incur billing charges, and access project-level files and batches.",
    smallestSafeScope:
      "Restrict to a dedicated project with a hard spend limit and only the required model permissions.",
    fixSteps: [
      "Verify the service account belongs to a dedicated project with a monthly spend limit.",
      "Rotate the key in OpenAI Platform -> Project -> Service accounts if leaked.",
    ],
    createKeyUrl: "https://platform.openai.com/api-keys",
    revokeKeyUrl: "https://platform.openai.com/api-keys",
    docUrl: "https://platform.openai.com/docs/api-reference/authentication",
    lastVerified: LAST_VERIFIED,
  },
  {
    id: "openai-legacy-key",
    provider: "OpenAI",
    keyType: "Legacy user API key (sk-)",
    pattern: /^sk-(?!ant-|proj-|svcacct-|admin-)[A-Za-z0-9]{32,}$/,
    severity: "high",
    confidence: "certain",
    secretClass: "secret",
    scopeReadableOffline: true,
    impact:
      "Legacy user-level OpenAI key with broad access across projects and full billing exposure.",
    smallestSafeScope:
      "Replace with a project-scoped restricted key (sk-proj-) with explicit endpoint limits and a project budget cap.",
    fixSteps: [
      "Create a new project-scoped key (sk-proj-) with Restricted permissions.",
      "Configure a monthly budget limit on that project.",
      "Swap the key in .env and revoke the legacy sk- key.",
    ],
    createKeyUrl: "https://platform.openai.com/api-keys",
    revokeKeyUrl: "https://platform.openai.com/api-keys",
    docUrl: "https://platform.openai.com/docs/api-reference/authentication",
    lastVerified: LAST_VERIFIED,
  },

  // 5. Anthropic
  {
    id: "anthropic-admin-key",
    provider: "Anthropic",
    keyType: "Organization admin API key (sk-ant-admin)",
    pattern: /^sk-ant-admin[0-9A-Za-z_-]{20,}$/,
    severity: "critical",
    confidence: "certain",
    secretClass: "secret",
    scopeReadableOffline: true,
    impact:
      "Full Anthropic organization admin access: manage workspaces, create/revoke API keys, invite/remove members, and inspect usage.",
    smallestSafeScope:
      "Never place an Anthropic admin key in an app .env. Replace with a workspace-scoped API key (sk-ant-api03-) with a spend limit.",
    fixSteps: [
      "Create a workspace-scoped standard API key in Anthropic Console.",
      "Set a monthly spend limit on the workspace.",
      "Remove sk-ant-admin* from .env and revoke it immediately in Console -> Settings -> Admin API keys.",
    ],
    createKeyUrl: "https://console.anthropic.com/settings/keys",
    revokeKeyUrl: "https://console.anthropic.com/settings/admin-keys",
    docUrl: "https://docs.anthropic.com/en/api/admin-api/apikeys/get-api-key",
    lastVerified: LAST_VERIFIED,
  },
  {
    id: "anthropic-api-key",
    provider: "Anthropic",
    keyType: "Workspace API key (sk-ant-api)",
    pattern: /^sk-ant-api[0-9A-Za-z_-]{20,}$/,
    severity: "high",
    confidence: "certain",
    secretClass: "secret",
    scopeReadableOffline: false,
    impact:
      "Can call Claude API endpoints and run up billable token usage up to the workspace spend cap.",
    smallestSafeScope:
      "Isolate per environment in its own Anthropic workspace with a tight monthly spend cap; keep server-side only.",
    fixSteps: [
      "Create a dedicated workspace (dev/staging/prod) in Anthropic Console with a monthly spend limit.",
      "Generate one key per environment and keep it out of client bundles.",
      "Delete and replace the key if exposed.",
    ],
    createKeyUrl: "https://console.anthropic.com/settings/keys",
    revokeKeyUrl: "https://console.anthropic.com/settings/keys",
    docUrl: "https://docs.anthropic.com/en/api/getting-started",
    lastVerified: LAST_VERIFIED,
  },

  // 6. Supabase (non-JWT secret & publishable formats; JWTs handled by JWT analyzer)
  {
    id: "supabase-secret-key",
    provider: "Supabase",
    keyType: "Secret key (sb_secret_)",
    pattern: /^sb_secret_[A-Za-z0-9_-]{20,}$/,
    severity: "critical",
    confidence: "certain",
    secretClass: "secret",
    scopeReadableOffline: true,
    impact:
      "Elevated server-side Supabase key that bypasses Row Level Security (RLS) and can read, modify, or delete every table and user.",
    smallestSafeScope:
      "Use only in trusted backend services. For client/browser access, use the publishable/anon key paired with strict Row Level Security policies.",
    fixSteps: [
      "Ensure sb_secret_ is only used in server-side code (API routes, Edge Functions, workers).",
      "In frontend code, switch to the sb_publishable_ (or anon) key and enforce RLS on every table.",
      "Rotate the secret key in Supabase Dashboard -> Project Settings -> API Keys if leaked.",
    ],
    createKeyUrl: "https://supabase.com/dashboard/project/_/settings/api-keys",
    revokeKeyUrl: "https://supabase.com/dashboard/project/_/settings/api-keys",
    docUrl: "https://supabase.com/docs/guides/api/api-keys",
    lastVerified: LAST_VERIFIED,
  },
  {
    id: "supabase-publishable-key",
    provider: "Supabase",
    keyType: "Publishable key (sb_publishable_)",
    pattern: /^sb_publishable_[A-Za-z0-9_-]{20,}$/,
    severity: "info",
    confidence: "certain",
    secretClass: "publishable",
    scopeReadableOffline: true,
    impact:
      "Designed for public client use, provided Row Level Security (RLS) is enabled on all tables.",
    smallestSafeScope:
      "Safe in public frontend env vars; double-check that RLS is enabled on every Supabase table.",
    fixSteps: [
      "Confirm Row Level Security (RLS) is enabled on all public-schema tables in Supabase.",
    ],
    createKeyUrl: "https://supabase.com/dashboard/project/_/settings/api-keys",
    revokeKeyUrl: "https://supabase.com/dashboard/project/_/settings/api-keys",
    docUrl: "https://supabase.com/docs/guides/api/api-keys",
    lastVerified: LAST_VERIFIED,
  },

  // 7. Firebase / Google
  {
    id: "firebase-web-api-key",
    provider: "Firebase",
    keyType: "Firebase Web API key (AIza)",
    pattern: /^AIza[0-9A-Za-z_-]{35}$/,
    keyNamePattern: /FIREBASE/i,
    severity: "info",
    confidence: "certain",
    secretClass: "publishable",
    scopeReadableOffline: false,
    impact:
      "Firebase Web API keys are intentionally public project identifiers used by client SDKs. Security is enforced by Firebase Security Rules, App Check, and GCP API restrictions rather than keeping this key secret.",
    smallestSafeScope:
      "Safe in public frontend env vars; restrict this key in Google Cloud Console to Firebase APIs + your production HTTP referrers and enforce Firestore/Storage Security Rules.",
    fixSteps: [
      "Verify Firestore, Realtime Database, and Storage Security Rules deny unauthorized reads/writes.",
      "Restrict this key in Google Cloud Console -> APIs & Services -> Credentials to only Firebase APIs and your production domains.",
      "Enable Firebase App Check to reduce abuse from non-app clients.",
    ],
    createKeyUrl: "https://console.firebase.google.com/",
    revokeKeyUrl: "https://console.cloud.google.com/apis/credentials",
    docUrl: "https://firebase.google.com/docs/projects/api-keys",
    lastVerified: LAST_VERIFIED,
  },
  {
    id: "google-api-key",
    provider: "Google / Firebase",
    keyType: "Google API key (AIza)",
    pattern: /^AIza[0-9A-Za-z_-]{35}$/,
    severity: "medium",
    confidence: "certain",
    secretClass: "secret",
    scopeReadableOffline: false,
    impact:
      "Google Cloud / Maps / Gemini / Firebase API key. If unrestricted, anyone can call enabled Google APIs (e.g. Maps, Gemini, Places) and bill your GCP project.",
    smallestSafeScope:
      "Restrict the key in Google Cloud Console to specific APIs AND either HTTP referrers (for browser keys) or server IP addresses (for backend keys).",
    fixSteps: [
      "Open Google Cloud Console -> APIs & Services -> Credentials and select this key.",
      "Under API restrictions, allow only the exact APIs your app uses.",
      "Under Application restrictions, lock to your production HTTP referrers or server IPs.",
      "Rotate the key if it is a server-side Gemini/Cloud key that was exposed publicly.",
    ],
    createKeyUrl: "https://console.cloud.google.com/apis/credentials",
    revokeKeyUrl: "https://console.cloud.google.com/apis/credentials",
    docUrl: "https://cloud.google.com/docs/authentication/api-keys",
    lastVerified: LAST_VERIFIED,
  },

  {
    id: "google-authorization-key",
    provider: "Google / Firebase",
    keyType: "Google authorization key (AQ.)",
    pattern: /^AQ\.[0-9A-Za-z_-]{40,200}$/,
    severity: "high",
    confidence: "likely",
    secretClass: "secret",
    scopeReadableOffline: false,
    impact:
      "Authenticates as the bound Google Cloud service account on supported APIs, such as Gemini. Use can consume project quota and incur charges; access depends on API restrictions and the account's IAM permissions.",
    smallestSafeScope:
      "Restrict the key to the one API your app calls, such as the Gemini API. Bind it to a dedicated service account with only the IAM permissions needed; prefer short-lived credentials for supported production workloads.",
    fixSteps: [
      "Inspect the key's API restrictions and the bound service account's IAM roles in Google Cloud Console.",
      "Create a restricted replacement on a dedicated least-privilege service account and store it on the server.",
      "Deploy the replacement and delete the old key.",
    ],
    createKeyUrl: "https://console.cloud.google.com/apis/credentials",
    revokeKeyUrl: "https://console.cloud.google.com/apis/credentials",
    docUrl: "https://cloud.google.com/docs/authentication/api-keys",
    lastVerified: LAST_VERIFIED,
  },

  // 8. Slack
  {
    id: "slack-user-token",
    provider: "Slack",
    keyType: "User OAuth token (xoxp-)",
    pattern: /^xoxp-[0-9A-Za-z-]{20,}$/,
    severity: "high",
    confidence: "certain",
    secretClass: "secret",
    scopeReadableOffline: false,
    impact:
      "Acts as an individual Slack user: can read private channels and DMs, post messages as that person, and access files based on user scopes.",
    smallestSafeScope:
      "Replace with a bot token (xoxb-) limited to specific channels and minimal scopes (e.g. chat:write only), or an incoming webhook for one-way posts.",
    fixSteps: [
      "Open api.slack.com/apps -> OAuth & Permissions and remove unnecessary User Token Scopes.",
      "Switch to a Bot Token (xoxb-) with only the required bot scopes (e.g., chat:write).",
      "Revoke the xoxp- token immediately if it was exposed.",
    ],
    createKeyUrl: "https://api.slack.com/apps",
    revokeKeyUrl: "https://api.slack.com/apps",
    docUrl: "https://api.slack.com/authentication/token-types",
    lastVerified: LAST_VERIFIED,
  },
  {
    id: "slack-bot-token",
    provider: "Slack",
    keyType: "Bot OAuth token (xoxb-)",
    pattern: /^xoxb-[0-9A-Za-z-]{20,}$/,
    severity: "medium",
    confidence: "certain",
    secretClass: "secret",
    scopeReadableOffline: false,
    impact:
      "Acts as the Slack bot in channels it has been invited to; exact scopes (read history, post, manage channels) are not readable offline.",
    smallestSafeScope:
      "Audit bot scopes in api.slack.com/apps and keep only what the bot needs (e.g. chat:write). For simple alerts, use a single-channel Incoming Webhook.",
    fixSteps: [
      "Review Bot Token Scopes in api.slack.com/apps -> OAuth & Permissions.",
      "Invite the bot only to the specific channels it needs.",
      "Rotate the token in api.slack.com/apps if exposed.",
    ],
    createKeyUrl: "https://api.slack.com/apps",
    revokeKeyUrl: "https://api.slack.com/apps",
    docUrl: "https://api.slack.com/authentication/token-types",
    lastVerified: LAST_VERIFIED,
  },
  {
    id: "slack-app-token",
    provider: "Slack",
    keyType: "App-level token (xapp-)",
    pattern: /^xapp-[0-9A-Za-z-]{20,}$/,
    severity: "medium",
    confidence: "certain",
    secretClass: "secret",
    scopeReadableOffline: false,
    impact:
      "App-level Slack token (often used for Socket Mode connections or app configuration APIs across workspaces).",
    smallestSafeScope:
      "Restrict to only connections:write if used for Socket Mode, and rotate immediately if exposed.",
    fixSteps: [
      "Open api.slack.com/apps -> Basic Information -> App-Level Tokens.",
      "Verify only the required scope (such as connections:write) is granted.",
      "Revoke and regenerate the token if leaked.",
    ],
    createKeyUrl: "https://api.slack.com/apps",
    revokeKeyUrl: "https://api.slack.com/apps",
    docUrl: "https://api.slack.com/authentication/token-types#app",
    lastVerified: LAST_VERIFIED,
  },

  // 9. Twilio
  {
    id: "twilio-account-sid",
    provider: "Twilio",
    keyType: "Account SID (AC...)",
    pattern: /^AC[a-f0-9]{32}$/,
    severity: "low",
    confidence: "certain",
    secretClass: "config",
    scopeReadableOffline: true,
    impact:
      "Twilio account identifier. Harmless alone, but paired with an Auth Token or API Key Secret it grants programmatic access to SMS, voice, and billing.",
    smallestSafeScope:
      "Use a Restricted API Key (SK...) instead of the master Auth Token when authenticating with this Account SID.",
    fixSteps: [
      "Pair this Account SID with a scoped Twilio API Key (SK...) rather than the master Auth Token.",
    ],
    createKeyUrl: "https://console.twilio.com/us1/account/keys-credentials/api-keys",
    revokeKeyUrl: "https://console.twilio.com/us1/account/keys-credentials/api-keys",
    docUrl: "https://www.twilio.com/docs/iam/api-keys",
    lastVerified: LAST_VERIFIED,
    pairGroup: "twilio",
    pairRole: "id",
  },
  {
    id: "twilio-api-key-sid",
    provider: "Twilio",
    keyType: "API Key SID (SK...)",
    pattern: /^SK[a-f0-9]{32}$/,
    keyNamePattern: /TWILIO/i,
    severity: "medium",
    confidence: "likely",
    secretClass: "secret",
    scopeReadableOffline: false,
    impact:
      "Twilio API Key identifier. When paired with its secret, can call Twilio APIs according to the key's Standard/Restricted permissions.",
    smallestSafeScope:
      "Use a Restricted API Key scoped only to the Twilio product needed (e.g., Programmable Messaging: create) rather than a Standard or Main key.",
    fixSteps: [
      "Check whether this key is Restricted or Standard in Twilio Console -> Account -> API keys & tokens.",
      "Delete and replace the key if its paired secret was leaked.",
    ],
    createKeyUrl: "https://console.twilio.com/us1/account/keys-credentials/api-keys",
    revokeKeyUrl: "https://console.twilio.com/us1/account/keys-credentials/api-keys",
    docUrl: "https://www.twilio.com/docs/iam/api-keys/restricted-api-keys",
    lastVerified: LAST_VERIFIED,
  },
  {
    id: "twilio-auth-token",
    provider: "Twilio",
    keyType: "Master Auth Token",
    pattern: /^[a-f0-9]{32}$/,
    keyNamePattern: /TWILIO.*(AUTH_TOKEN|TOKEN|SECRET)/i,
    severity: "high",
    confidence: "likely",
    secretClass: "secret",
    scopeReadableOffline: true,
    impact:
      "Master Twilio account credential: can send SMS/calls worldwide (SMS pumping fraud), read message logs, and modify subaccounts/billing.",
    smallestSafeScope:
      "Replace the master Auth Token with a Twilio Restricted API Key scoped strictly to the endpoints your app calls.",
    fixSteps: [
      "Open Twilio Console -> Account -> API keys & tokens -> Create API key -> Restricted.",
      "Grant only the exact permissions needed (e.g., Messages: Create).",
      "Update your app to authenticate with the API Key SID + Secret, and rotate the secondary/primary Auth Token if exposed.",
    ],
    createKeyUrl: "https://console.twilio.com/us1/account/keys-credentials/api-keys",
    revokeKeyUrl: "https://console.twilio.com/us1/account/keys-credentials/api-keys",
    docUrl: "https://www.twilio.com/docs/iam/api-keys/restricted-api-keys",
    lastVerified: LAST_VERIFIED,
    pairGroup: "twilio",
    pairRole: "secret",
  },

  // 10. SendGrid
  {
    id: "sendgrid-api-key",
    provider: "SendGrid",
    keyType: "API key (SG.)",
    pattern: /^SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{20,}$/,
    severity: "high",
    confidence: "certain",
    secretClass: "secret",
    scopeReadableOffline: false,
    impact:
      "Can send email as your verified domain (phishing/spam risk, domain reputation damage) and, if Full Access, read contacts and manage account settings.",
    smallestSafeScope:
      "Create a Restricted Access SendGrid API key with only Mail Send -> Mail Send enabled (all other permissions Off).",
    fixSteps: [
      "Open SendGrid -> Settings -> API Keys -> Create API Key -> Restricted Access.",
      "Enable only 'Mail Send' (leave Billing, API Keys, Marketing, and Settings off).",
      "Replace the key in .env and delete the old key in SendGrid.",
    ],
    createKeyUrl: "https://app.sendgrid.com/settings/api_keys",
    revokeKeyUrl: "https://app.sendgrid.com/settings/api_keys",
    docUrl: "https://www.twilio.com/docs/sendgrid/ui/account-and-settings/api-keys",
    lastVerified: LAST_VERIFIED,
  },

  // 11. Resend
  {
    id: "resend-api-key",
    provider: "Resend",
    keyType: "API key (re_)",
    pattern: /^re_[1-9A-HJ-NP-Za-km-z]{8}_[1-9A-HJ-NP-Za-km-z]{24}$/,
    severity: "high",
    confidence: "certain",
    secretClass: "secret",
    scopeReadableOffline: false,
    impact:
      "Can send email from an authorized domain, risking abuse and damage to sender reputation. Full-access keys can also manage resources such as domains and API keys.",
    smallestSafeScope:
      "Use a Sending access key restricted to the single verified domain your app sends from, rather than a Full access key.",
    fixSteps: [
      "Create a Sending access key in Resend and select the sending domain.",
      "Deploy it to the server and delete the old key.",
    ],
    createKeyUrl: "https://resend.com/api-keys",
    revokeKeyUrl: "https://resend.com/api-keys",
    docUrl: "https://resend.com/docs/dashboard/api-keys/introduction",
    lastVerified: LAST_VERIFIED,
  },

  // 12. Upstash
  {
    id: "upstash-redis-rest-token",
    provider: "Upstash",
    keyType: "Redis REST token",
    pattern: /^[A-Za-z0-9+/_-]{24,256}={0,2}$/,
    keyNamePattern: /(?:^|_)(?:UPSTASH_REDIS_(?:REST_)?|KV_REST_API_)(?:READ_?ONLY_)?TOKEN$/i,
    validator: (value) => !isPlaceholder(value),
    severity: "high",
    confidence: "likely",
    secretClass: "secret",
    scopeReadableOffline: false,
    impact:
      "Can read data from the associated Redis database. A Standard token can also modify or delete data and run administrative commands.",
    smallestSafeScope:
      "Use a Read Only token for read-only workloads; confirm its access in the Upstash Console rather than relying on the variable name. For narrower access or writes, issue a Redis ACL REST token limited to the commands and keys your service needs.",
    fixSteps: [
      "Check the Redis database's REST token type in the Upstash Console.",
      "Deploy a scoped replacement and rotate the exposed credential.",
    ],
    createKeyUrl: "https://console.upstash.com/redis",
    revokeKeyUrl: "https://console.upstash.com/redis",
    docUrl: "https://upstash.com/docs/redis/features/restapi",
    lastVerified: LAST_VERIFIED,
  },
  {
    id: "upstash-qstash-token",
    provider: "Upstash",
    keyType: "QStash API token",
    pattern: /^[A-Za-z0-9+/_-]{24,256}={0,2}$/,
    validator: (value, key) =>
      !isPlaceholder(value) && (
        /^eyJVc2VySUQiOi[A-Za-z0-9+/]{66,242}={0,2}$/.test(value) ||
        /(?:^|_)(?:UPSTASH_)?QSTASH_(?:REST_)?(?:READ_?ONLY_)?TOKEN$/i.test(key)
      ),
    severity: "high",
    confidence: "likely",
    secretClass: "secret",
    scopeReadableOffline: false,
    impact:
      "May expose QStash messages or logs. A write-capable token can publish messages, change schedules, or consume your quota.",
    smallestSafeScope:
      "Use a QStash Read-only token for monitoring. Keep publishing tokens on the backend and isolate workloads that should not share message or schedule access.",
    fixSteps: [
      "Check the token type in the QStash console and choose Read-only if publishing is not required.",
      "Rotate the exposed token and update the services that use it.",
    ],
    createKeyUrl: "https://console.upstash.com/qstash",
    revokeKeyUrl: "https://console.upstash.com/qstash",
    docUrl: "https://upstash.com/docs/qstash/howto/readonly-token",
    lastVerified: LAST_VERIFIED,
  },
  {
    id: "upstash-vector-rest-token",
    provider: "Upstash",
    keyType: "Vector REST token",
    pattern: /^[A-Za-z0-9+/_-]{24,256}={0,2}$/,
    keyNamePattern: /(?:^|_)UPSTASH_VECTOR_(?:REST_)?(?:READ_?ONLY_)?TOKEN$/i,
    validator: (value) => !isPlaceholder(value),
    severity: "high",
    confidence: "likely",
    secretClass: "secret",
    scopeReadableOffline: false,
    impact:
      "Can query data and metadata in the associated Vector index. A write-capable token can alter or delete indexed data.",
    smallestSafeScope:
      "Use the index's Read Only token for query and fetch workloads. Keep write tokens server-side and use separate indexes for workloads that need independent access.",
    fixSteps: [
      "Inspect the index's credentials in the Upstash Console and use Read Only unless writes are required.",
      "Deploy the replacement and rotate the exposed token.",
    ],
    createKeyUrl: "https://console.upstash.com/vector",
    revokeKeyUrl: "https://console.upstash.com/vector",
    docUrl: "https://upstash.com/docs/vector/api/endpoints/query",
    lastVerified: LAST_VERIFIED,
  },

  // 13. X / Twitter
  {
    id: "x-bearer-token",
    provider: "X / Twitter",
    keyType: "App-only bearer token",
    pattern: /^A{22}[0-9A-Za-z%+/_-]{60,130}={0,2}$/,
    severity: "medium",
    confidence: "likely",
    secretClass: "secret",
    scopeReadableOffline: false,
    impact:
      "Can read X API data available to the app and consume its quota or paid usage. An app-only bearer token cannot post on behalf of a user.",
    smallestSafeScope:
      "Use a dedicated app with app-only access for public-data reads. Do not substitute a user token with write scopes for a read-only integration.",
    fixSteps: [
      "Regenerate the bearer token under Keys and Tokens in the X Developer Console.",
      "Keep the replacement server-side and check app usage for unexpected requests.",
    ],
    createKeyUrl: "https://console.x.com/",
    revokeKeyUrl: "https://console.x.com/",
    docUrl: "https://docs.x.com/fundamentals/authentication/oauth-2-0/application-only",
    lastVerified: LAST_VERIFIED,
  },
  {
    id: "x-api-key",
    provider: "X / Twitter",
    keyType: "OAuth 1.0a API key (consumer key)",
    pattern: /^[A-Za-z0-9]{25}$/,
    keyNamePattern: /(?:^|_)(?:X|TWITTER)_(?:API|CONSUMER)_KEY$/i,
    severity: "low",
    confidence: "likely",
    secretClass: "secret",
    scopeReadableOffline: false,
    impact:
      "Identifies an X app. The key alone cannot act on behalf of a user; it is used with the API key secret and, for user-context requests, user credentials.",
    smallestSafeScope:
      "Prefer OAuth 2.0 app-only authentication for public reads or user authorization with only the scopes needed. While using OAuth 1.0a, keep the app Read only unless it needs to write.",
    fixSteps: [
      "Check app permissions in the X Developer Console.",
      "Regenerate the key pair if the paired secret was exposed.",
    ],
    createKeyUrl: "https://console.x.com/",
    revokeKeyUrl: "https://console.x.com/",
    docUrl: "https://docs.x.com/fundamentals/authentication/oauth-1-0a/api-key-and-secret",
    lastVerified: LAST_VERIFIED,
  },
  {
    id: "x-api-key-secret",
    provider: "X / Twitter",
    keyType: "OAuth 1.0a API key secret (consumer secret)",
    pattern: /^[A-Za-z0-9]{35,50}$/,
    keyNamePattern: /(?:^|_)(?:X|TWITTER)_(?:API_(?:KEY_)?SECRET|CONSUMER_SECRET)$/i,
    severity: "high",
    confidence: "likely",
    secretClass: "secret",
    scopeReadableOffline: false,
    impact:
      "With the matching API key, can authenticate as the app and obtain app-only access. Acting for a user also requires that user's credentials.",
    smallestSafeScope:
      "Use a dedicated app-only bearer token for public-data reads. For user actions, prefer OAuth 2.0 with PKCE and request only the required user scopes.",
    fixSteps: [
      "Regenerate the API key and secret in the X Developer Console.",
      "Update the backend and review app access and usage.",
    ],
    createKeyUrl: "https://console.x.com/",
    revokeKeyUrl: "https://console.x.com/",
    docUrl: "https://docs.x.com/fundamentals/authentication/oauth-1-0a/api-key-and-secret",
    lastVerified: LAST_VERIFIED,
  },
  {
    id: "x-user-access-token",
    provider: "X / Twitter",
    keyType: "User access token or token secret",
    pattern: /^(?:[0-9]{1,25}-)?[A-Za-z0-9_-]{24,200}={0,2}$/,
    keyNamePattern: /(?:^|_)(?:X|TWITTER)_ACCESS_TOKEN(?:_SECRET)?$/i,
    severity: "high",
    confidence: "likely",
    secretClass: "secret",
    scopeReadableOffline: false,
    impact:
      "Can authorize calls in a user's context, including posting or other writes if permitted. OAuth 1.0a requires the matching token, token secret, and app credentials.",
    smallestSafeScope:
      "Use OAuth 2.0 with PKCE and request only the required scopes (e.g., tweet.read and users.read for reads). Omit write scopes and offline.access unless required.",
    fixSteps: [
      "Revoke the exposed user credential and reauthorize the app with narrower permissions.",
      "Use app-only access instead if the workload does not need user context.",
    ],
    createKeyUrl: "https://console.x.com/",
    revokeKeyUrl: "https://console.x.com/",
    docUrl: "https://docs.x.com/fundamentals/authentication/oauth-2-0/authorization-code",
    lastVerified: LAST_VERIFIED,
  },


  // 14. Payments
  {
    id: "razorpay-key-id",
    provider: "Razorpay",
    keyType: "Checkout key ID (rzp_live_ / rzp_test_)",
    pattern: /^rzp_(?:live|test)_[A-Za-z0-9]{14}$/,
    severity: "info",
    confidence: "certain",
    secretClass: "publishable",
    scopeReadableOffline: true,
    impact:
      "Identifies the merchant for Checkout. The key ID alone does not authenticate Razorpay API requests.",
    smallestSafeScope:
      "Expose only the key ID in Checkout and keep the matching secret on the server.",
    fixSteps: [
      "Confirm the frontend uses the key ID, not the key secret.",
    ],
    createKeyUrl: "https://dashboard.razorpay.com/",
    revokeKeyUrl: "https://dashboard.razorpay.com/",
    docUrl: "https://razorpay.com/docs/payments/payment-gateway/web-integration/standard/",
    lastVerified: LAST_VERIFIED,
  },
  {
    id: "razorpay-key-secret",
    provider: "Razorpay",
    keyType: "API key secret",
    pattern: /^[A-Za-z0-9]{24}$/,
    keyNamePattern: /(?:^|_)RAZORPAY_(?:(?:API_|API_KEY_|KEY_)?)SECRET$/i,
    validator: (value) => !isPlaceholder(value),
    severity: "high",
    confidence: "likely",
    secretClass: "secret",
    scopeReadableOffline: false,
    impact:
      "With the matching key ID, can call payment APIs available to the account, including captures and refunds in live mode.",
    smallestSafeScope:
      "Use test keys outside production. Keep live credentials in a dedicated backend that exposes only the payment operations the integration needs.",
    fixSteps: [
      "Check the paired key ID to identify the mode.",
      "Generate a new key pair, deploy it to the backend, and deactivate the old pair.",
    ],
    createKeyUrl: "https://dashboard.razorpay.com/",
    revokeKeyUrl: "https://dashboard.razorpay.com/",
    docUrl: "https://razorpay.com/docs/api/authentication/",
    lastVerified: LAST_VERIFIED,
  },
  {
    id: "paypal-access-token",
    provider: "PayPal",
    keyType: "REST OAuth access token (A21AA)",
    pattern: /^A21AA[A-Za-z0-9_-]{80,}$/,
    severity: "high",
    confidence: "likely",
    secretClass: "secret",
    scopeReadableOffline: false,
    impact:
      "A bearer can call PayPal REST APIs until expiration. Depending on the app's grants, it may access order data, capture payments, or issue refunds.",
    smallestSafeScope:
      "Use a dedicated REST app with only required features, keep sandbox and live apps separate, and obtain short-lived access tokens on demand.",
    fixSteps: [
      "Review the REST app's enabled features and recent API usage.",
      "If the client secret was also exposed, rotate it and issue fresh access tokens.",
    ],
    createKeyUrl: "https://developer.paypal.com/dashboard/applications",
    revokeKeyUrl: "https://developer.paypal.com/dashboard/applications",
    docUrl: "https://developer.paypal.com/api/rest/authentication/",
    lastVerified: LAST_VERIFIED,
  },
  {
    id: "paddle-live-api-key",
    provider: "Paddle",
    keyType: "Live API key (pdl_live_apikey_)",
    pattern: /^pdl_live_apikey_[a-z0-9]{26}_[A-Za-z0-9]{22}_[A-Za-z0-9]{3}$/,
    severity: "high",
    confidence: "certain",
    secretClass: "secret",
    scopeReadableOffline: false,
    impact:
      "Can access live billing data or modify transactions and subscriptions according to the key's permissions.",
    smallestSafeScope:
      "Grant only the API permissions this backend calls, set an expiration, and use a separate key for each integration.",
    fixSteps: [
      "Create a replacement in the matching environment with only required permissions.",
      "Deploy it on the server and revoke the exposed key.",
    ],
    createKeyUrl: "https://vendors.paddle.com/",
    revokeKeyUrl: "https://vendors.paddle.com/",
    docUrl: "https://developer.paddle.com/api-reference/about/authentication/",
    lastVerified: LAST_VERIFIED,
  },
  {
    id: "paddle-sandbox-api-key",
    provider: "Paddle",
    keyType: "Sandbox API key (pdl_sdbx_apikey_)",
    pattern: /^pdl_sdbx_apikey_[a-z0-9]{26}_[A-Za-z0-9]{22}_[A-Za-z0-9]{3}$/,
    severity: "low",
    confidence: "certain",
    secretClass: "secret",
    scopeReadableOffline: false,
    impact:
      "Can access or modify sandbox billing data according to its permissions; it does not authorize live payments.",
    smallestSafeScope:
      "Grant only the API permissions this backend calls, set an expiration, and use a separate key for each integration.",
    fixSteps: [
      "Create a replacement in the matching environment with only required permissions.",
      "Deploy it on the server and revoke the exposed key.",
    ],
    createKeyUrl: "https://sandbox-vendors.paddle.com/",
    revokeKeyUrl: "https://sandbox-vendors.paddle.com/",
    docUrl: "https://developer.paddle.com/api-reference/about/authentication/",
    lastVerified: LAST_VERIFIED,
  },
  {
    id: "paddle-client-token",
    provider: "Paddle",
    keyType: "Paddle.js client-side token",
    pattern: /^(?:live|test)_[a-z0-9]{27}$/,
    keyNamePattern: /(?:^|_)PADDLE_CLIENT_(?:SIDE_)?TOKEN$/i,
    severity: "info",
    confidence: "likely",
    secretClass: "publishable",
    scopeReadableOffline: true,
    impact:
      "Designed for Paddle.js checkout and price previews. It does not grant server-side API access.",
    smallestSafeScope:
      "Use only the client-side token in Paddle.js and keep API keys on the backend.",
    fixSteps: [
      "Check that the client token is for the intended live or sandbox environment.",
    ],
    createKeyUrl: "https://vendors.paddle.com/",
    revokeKeyUrl: "https://vendors.paddle.com/",
    docUrl: "https://developer.paddle.com/paddle-js/about/client-side-tokens/",
    lastVerified: LAST_VERIFIED,
  },
  {
    id: "lemonsqueezy-api-key",
    provider: "Lemon Squeezy",
    keyType: "API key (RS256 JWT)",
    pattern: /^eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{100,}$/,
    keyNamePattern: /(?:^|_)LEMON_?SQUEEZY_API_KEY$/i,
    validator: (value) => {
      const jwt = decodeJwt(value);
      return jwt?.alg === "RS256" && typeof jwt.aud === "string" && jwt.exp !== undefined;
    },
    severity: "high",
    confidence: "likely",
    secretClass: "secret",
    scopeReadableOffline: false,
    impact:
      "Can access store or customer data and invoke billing operations available to the issuing account and mode.",
    smallestSafeScope:
      "Use a dedicated key per backend integration and test-mode keys outside production. Limit callers to the specific operations exposed by your backend.",
    fixSteps: [
      "Check the key's mode in the Lemon Squeezy dashboard.",
      "Issue a replacement in that mode and revoke the exposed key.",
    ],
    createKeyUrl: "https://app.lemonsqueezy.com/settings/api",
    revokeKeyUrl: "https://app.lemonsqueezy.com/settings/api",
    docUrl: "https://docs.lemonsqueezy.com/api/getting-started/requests",
    lastVerified: LAST_VERIFIED,
  },


  // 15. Developer tools
  {
    id: "cloudflare-global-api-key",
    provider: "Cloudflare",
    keyType: "Global API key (cfk_)",
    pattern: /^cfk_[A-Za-z0-9_-]{41,}$/,
    severity: "critical",
    confidence: "likely",
    secretClass: "secret",
    scopeReadableOffline: true,
    impact:
      "Grants access to Cloudflare APIs with the user's privileges when used with the account email, including account and zone changes.",
    smallestSafeScope:
      "Replace the Global API Key with an API token limited to the required actions and account or zone.",
    fixSteps: [
      "Migrate integrations to scoped tokens and rotate the Global API Key in the Cloudflare dashboard.",
    ],
    createKeyUrl: "https://dash.cloudflare.com/",
    revokeKeyUrl: "https://dash.cloudflare.com/",
    docUrl: "https://developers.cloudflare.com/fundamentals/api/get-started/token-formats/",
    lastVerified: LAST_VERIFIED,
  },
  {
    id: "cloudflare-api-token",
    provider: "Cloudflare",
    keyType: "User or account API token (cfut_ / cfat_)",
    pattern: /^cf(?:ut|at)_[A-Za-z0-9_-]{41,}$/,
    severity: "high",
    confidence: "likely",
    secretClass: "secret",
    scopeReadableOffline: false,
    impact:
      "Can act on Cloudflare accounts, zones, or services granted to the token. Write permissions may authorize DNS or deployment changes.",
    smallestSafeScope:
      "Grant only the required permissions on the intended account or zone (for example, DNS Edit on one zone). Limit client IPs and validity where practical.",
    fixSteps: [
      "Create a scoped replacement in the Cloudflare dashboard and revoke the exposed token.",
    ],
    createKeyUrl: "https://dash.cloudflare.com/",
    revokeKeyUrl: "https://dash.cloudflare.com/",
    docUrl: "https://developers.cloudflare.com/fundamentals/api/get-started/create-token/",
    lastVerified: LAST_VERIFIED,
  },
  {
    id: "sentry-personal-token",
    provider: "Sentry",
    keyType: "Personal auth token (sntryu_)",
    pattern: /^sntryu_[a-f0-9]{64}$/,
    severity: "high",
    confidence: "certain",
    secretClass: "secret",
    scopeReadableOffline: false,
    impact:
      "Can access Sentry projects and organizations available to the user, subject to the token's permissions.",
    smallestSafeScope:
      "For CI releases use a dedicated organization token. For user tools grant only the required read or write scopes.",
    fixSteps: [
      "Create a narrower replacement and revoke the exposed personal token in Sentry settings.",
    ],
    createKeyUrl: "https://sentry.io/settings/",
    revokeKeyUrl: "https://sentry.io/settings/",
    docUrl: "https://docs.sentry.io/account/auth-tokens/",
    lastVerified: LAST_VERIFIED,
  },
  {
    id: "sentry-org-token",
    provider: "Sentry",
    keyType: "Organization or service account auth token (sntrys_ / sntrym_)",
    pattern: /^sntry[sm]_[A-Za-z0-9+/]+={0,2}_[A-Za-z0-9+/]{43}$/,
    severity: "high",
    confidence: "certain",
    secretClass: "secret",
    scopeReadableOffline: false,
    impact:
      "Can access organization resources or perform automation such as managing releases, subject to the token's permissions.",
    smallestSafeScope:
      "Use a dedicated token for each workload and target organization. Grant only required permissions, such as the release permissions needed to upload artifacts.",
    fixSteps: [
      "Replace the token in CI or the service configuration and revoke the exposed token.",
    ],
    createKeyUrl: "https://sentry.io/settings/",
    revokeKeyUrl: "https://sentry.io/settings/",
    docUrl: "https://docs.sentry.io/account/auth-tokens/",
    lastVerified: LAST_VERIFIED,
  },
  {
    id: "posthog-personal-api-key",
    provider: "PostHog",
    keyType: "Personal API key (phx_)",
    pattern: /^phx_[A-Za-z0-9_-]{43,49}$/,
    severity: "high",
    confidence: "certain",
    secretClass: "secret",
    scopeReadableOffline: false,
    impact:
      "Can read private project data and change project resources if allowed by the key's scopes.",
    smallestSafeScope:
      "Limit project access and grant only the resource scopes this workload needs. Use OAuth for apps installed by other users.",
    fixSteps: [
      "Create a narrowly scoped replacement, deploy it server-side, and revoke the exposed key.",
    ],
    createKeyUrl: "https://app.posthog.com/settings/user-api-keys",
    revokeKeyUrl: "https://app.posthog.com/settings/user-api-keys",
    docUrl: "https://posthog.com/docs/api/personal-api-keys",
    lastVerified: LAST_VERIFIED,
  },
  {
    id: "posthog-project-token",
    provider: "PostHog",
    keyType: "Project token (phc_)",
    pattern: /^phc_[A-Za-z0-9_-]{43,44}$/,
    severity: "info",
    confidence: "certain",
    secretClass: "publishable",
    scopeReadableOffline: true,
    impact:
      "Designed for client-side event ingestion and feature flags, not private API access. A public token can still receive unwanted events.",
    smallestSafeScope:
      "Use the project token in client SDKs; put personal API keys only on the server and use separate test and production projects.",
    fixSteps: [
      "Confirm the client configuration contains only a project token.",
    ],
    createKeyUrl: "https://app.posthog.com/",
    revokeKeyUrl: "https://app.posthog.com/",
    docUrl: "https://posthog.com/docs/api",
    lastVerified: LAST_VERIFIED,
  },
  {
    id: "linear-api-key",
    provider: "Linear",
    keyType: "Personal API key (lin_api_)",
    pattern: /^lin_api_[A-Za-z0-9]{40}$/,
    severity: "high",
    confidence: "certain",
    secretClass: "secret",
    scopeReadableOffline: false,
    impact:
      "Can read or modify Linear workspace data within the key's permissible teams and operations.",
    smallestSafeScope:
      "Limit the key to the required teams and permissions. Use read access for reporting or a specific issue/comment permission instead of full access.",
    fixSteps: [
      "Create a replacement in Security & Access, migrate the integration, and revoke the old key.",
    ],
    createKeyUrl: "https://linear.app/settings/account/security",
    revokeKeyUrl: "https://linear.app/settings/account/security",
    docUrl: "https://linear.app/docs/api-and-webhooks",
    lastVerified: LAST_VERIFIED,
  },
  {
    id: "linear-oauth-token",
    provider: "Linear",
    keyType: "OAuth access token (lin_oauth_)",
    pattern: /^lin_oauth_[A-Za-z0-9_-]{32,128}$/,
    severity: "high",
    confidence: "likely",
    secretClass: "secret",
    scopeReadableOffline: false,
    impact:
      "Can read workspace data or act through the authorized app according to the approved scopes.",
    smallestSafeScope:
      "Request only the required OAuth scopes, such as read for reporting or issues:create for issue intake.",
    fixSteps: [
      "Revoke the app authorization or exposed token and reauthorize it with reduced scopes.",
    ],
    createKeyUrl: "https://linear.app/settings/account/security",
    revokeKeyUrl: "https://linear.app/settings/account/security",
    docUrl: "https://linear.app/developers/oauth-2-0-authentication",
    lastVerified: LAST_VERIFIED,
  },

  // Generic: PEM private key
  {
    id: "generic-pem-private-key",
    provider: "Generic",
    keyType: "PEM private key",
    pattern: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----/,
    severity: "critical",
    confidence: "certain",
    secretClass: "secret",
    scopeReadableOffline: true,
    impact:
      "Raw asymmetric private key: can forge signatures/JWTs, impersonate servers or GitHub Apps, or decrypt TLS/SSH traffic.",
    smallestSafeScope:
      "Store private keys in a dedicated secret manager or KMS (AWS KMS, GCP KMS, Vault) instead of a local .env file, and rotate immediately if exposed.",
    fixSteps: [
      "Generate a new key pair and revoke/remove the compromised public key from all relying services.",
      "Load private keys at runtime from a secret manager or KMS rather than committing or copying them in .env.",
    ],
    createKeyUrl: "https://docs.github.com/en/authentication/connecting-to-github-with-ssh",
    revokeKeyUrl: "https://docs.github.com/en/authentication/connecting-to-github-with-ssh",
    docUrl: "https://datatracker.ietf.org/doc/html/rfc7468",
    lastVerified: LAST_VERIFIED,
  },
];
