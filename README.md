# dotscope

Local `.env` secret impact checker CLI that inspects secrets **offline by default** and suggests the smallest safe scope for every key.

- **Offline by default:** zero network requests, zero telemetry, zero runtime dependencies.
- **Never prints raw secrets:** table and JSON findings show a redacted fingerprint (for example `sk_live_…4f2a`); SARIF omits values entirely.
- **Actionable output:** tells you what each secret is, what an attacker could do with it, and how to replace it with a least-privilege key.
- **Browser exposure detection:** flags secrets placed under `VITE_`, `NEXT_PUBLIC_`, `REACT_APP_`, `EXPO_PUBLIC_`, `PUBLIC_`, and other client-bundled prefixes as `CRITICAL`, while recognizing publishable keys (`pk_live_`, Supabase `anon`) as safe.

## Quick Start

With Node.js 22.12 or later, run it straight from npm without installing:

```bash
# Inspect .env* files in the current directory
npx dotscope

# Inspect specific files
npx dotscope .env .env.local

# Machine-readable JSON output
npx dotscope --json .env

# Fail CI on medium or higher findings (default: high)
npx dotscope --fail-on medium .env
```

To run the latest code from GitHub instead, use `npx github:swstica/dotscope`. In CI, pin a version (`npx dotscope@0.1.0`) so a new release can't change your results unexpectedly.

### Exit Codes

| Exit code | Meaning |
| --- | --- |
| `0` | Clean — no findings at or above `--fail-on` |
| `1` | One or more findings at or above `--fail-on` |
| `2` | CLI usage error or unreadable file |

### Options

| Flag | Description | Default |
| --- | --- | --- |
| `--format <format>` | Output as `table`, `json`, or `sarif` | `table` |
| `--json` | Alias for `--format json` when no explicit format is set | `false` |
| `--live` | Opt in to read-only scope checks with supported providers | `false` |
| `--fail-on <level>` | Threshold for exit code `1` (`info`, `low`, `medium`, `high`, `critical`, `none`) | `high` |
| `--ignore-file <path>` | Use a specific ignore file instead of searching for `.dotscopeignore` | auto-discover |
| `--no-ignore` | Report all findings, even if `--ignore-file` is also set | `false` |
| `--no-color` | Disable ANSI colors in terminal output | auto (`NO_COLOR` respected) |
| `-h, --help` | Show help message | — |
| `-v, --version` | Print CLI version | — |

### Suppress expected findings

Place a `.dotscopeignore` beside the scanned files or at the project root. For
each scanned file, dotscope uses the nearest `.dotscopeignore` in its directory
or an ancestor, stopping at the Git root (or filesystem root outside Git).
Ignore files are not combined.

```text
# One pattern per line; blank lines and # comments are ignored.
DEMO_TOKEN
FIXTURE_*
stripe-test-secret:PAYMENT_TEST_KEY
fixtures/**/.env.demo
```

Variable patterns match the entire name and are case-sensitive. Use `*`, `?`, or character classes
such as `[0-9]` for globs. Prefix a variable pattern with
`ruleId:` to suppress only a specific rule (the ID is `findings[].id` in JSON
output), or use `ruleId:*` to suppress that rule for all variables. A paired
credential finding is suppressed only when every variable it lists
matches, unless a file pattern matches.

Unscoped patterns starting with `.` or containing `/` match file paths:
`.env.demo` matches that basename, `./test.env` matches a file beside the
ignore file, and `**/` matches across directories. File globs also match
dot-prefixed path segments. Paths are relative to the ignore file and use
forward slashes.

`--ignore-file <path>` selects one file for the entire scan; relative flag
paths are resolved from the working directory. Use `--no-ignore` to audit
without suppressions. Suppressed findings are excluded from the output details,
`--fail-on` threshold and `--live` checks. The table shows their count, and
JSON reports it as `summary.suppressedFindings`.

### Duplicate secrets

When an identical secret value occurs in several scanned files, dotscope
applies suppressions first, then reports the remaining occurrences as one
finding with the highest severity. The table lists all locations. In JSON,
grouped findings have a `locations` array with each file, variable, and line;
the top-level location identifies the representative occurrence, preferring a
complete credential pair when available. Severity and public-exposure
guidance reflect the whole group.
SARIF includes those locations in a single result. Matching uses an internal
hash that is never included in the report.

### Pull request checks with GitHub Actions

The composite action runs the bundled CLI with Node.js 22.12+ and Bash. The
scan makes no outbound requests, installs no packages, and never runs live
checks. Runner setup and optional SARIF upload are separate from the scan.

```yaml
name: Check environment files
on: pull_request

permissions:
  contents: read
  # security-events: write # Enable if you uncomment the upload step.

jobs:
  dotscope:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
        with:
          persist-credentials: false
      - uses: actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020 # v4.4.0
        with:
          node-version: '22'
      - uses: swstica/dotscope@REPLACE_WITH_FULL_COMMIT_SHA
        with:
          path: .env.example
          fail-on: none
          format: sarif
          sarif-file: dotscope.sarif
      # Optional: upload the report to GitHub Code Scanning.
      # - uses: github/codeql-action/upload-sarif@819595899d1cfe1cc8699600736abce75d59edb3 # v4.39.6
      #   with:
      #     sarif_file: dotscope.sarif
```

Replace `REPLACE_WITH_FULL_COMMIT_SHA` with the full 40-character SHA of a
reviewed dotscope commit that contains the action. Point `path` to a file
available in the checkout; never commit real credentials to make them
available to the workflow. Only enable upload in repositories with
[GitHub Code Scanning](https://docs.github.com/en/code-security/code-scanning/introduction-to-code-scanning/about-code-scanning)
available and where the workflow is allowed to upload SARIF.
This example reports findings without failing the check so the upload can run.
Set `fail-on: high` to block pull requests with high or critical findings.

| Input | Description | Default |
| --- | --- | --- |
| `path` | One checkout-relative file path, not a glob. If omitted, the CLI discovers root `.env` and `.env.*` files, excluding standard templates. | auto-discover |
| `fail-on` | Fail for findings at or above `info`, `low`, `medium`, `high`, or `critical`. Set to `none` to report findings without failing. | `high` |
| `format` | Report format: `table`, `json`, or `sarif`. | `table` |
| `sarif-file` | Write to a new file relative to the checkout when `format: sarif`. The action won't overwrite an existing report. | log to stdout |
| `ignore-file` | Checkout-relative path to an explicit [ignore file](#suppress-expected-findings). | auto-discover |

### GitHub Code Scanning

From the root of the project you want to scan, export SARIF 2.1.0:

```bash
npx dotscope --format sarif --fail-on none .env > dotscope.sarif
```

When scanning a dotscope source checkout, run `npm install` first to build the local CLI.

Upload `dotscope.sarif` with [GitHub's SARIF upload action](https://docs.github.com/en/code-security/code-scanning/integrating-with-code-scanning/uploading-a-sarif-file-to-github). Use repository-relative paths for GitHub to match findings to source files; never commit a file that contains real credentials just to make it appear in Code Scanning.

The report includes rule definitions and file and line locations, but omits credential values, fingerprints, and decoded metadata. Critical and high findings map to `error`, medium to `warning`, and low and info to `note`. Diagnostics go to stderr. `--fail-on none` lets the upload step proceed when findings are present; CLI errors still exit with code `2`.

With `--live`, SARIF includes the verification outcome, scope availability, and a fixed explanation when scopes are unavailable. It does not include provider response details such as identities, account capabilities, model counts, or scope names.

### Live scope checks

Run `npx dotscope --live .env` to check supported credentials directly with their providers. This sends the detected credential only to its provider's fixed HTTPS endpoint, not to a dotscope backend. Each request is printed to stderr before sending (method and URL, never credentials), so JSON and SARIF still emit only JSON on stdout.

| Provider | Read-only request | What it verifies |
| --- | --- | --- |
| GitHub | `GET https://api.github.com/user` | Login, account type, and OAuth scopes when reported; fine-grained PAT repositories and permissions are not exposed |
| AWS | `POST https://sts.amazonaws.com/` (`GetCallerIdentity`) | Account, principal ARN, and user ID when returned; IAM policies and permissions are not exposed |
| Stripe | `GET https://api.stripe.com/v1/account` | Account, key mode, and whether charges and payouts are enabled when reported; standard secret keys have full account access, while restricted-key permissions are not exposed |
| Slack | `POST https://slack.com/api/auth.test` | Workspace, user and optional bot identity, and OAuth scopes when reported |
| OpenAI | `GET https://api.openai.com/v1/models` | Key access and the number of models returned when available; granular key permissions and project or organization scopes are not exposed |

Table and JSON output show the available live metadata and explain scope limitations. JSON records the result in each checked finding's `live` field: scope availability is `reported`, `none` (the provider listed no OAuth scopes), `unavailable` (the provider did not disclose the scopes), `full` (a standard Stripe secret key), or `unknown` (the check did not verify the key). Missing scope information does not mean the credential has no permissions.

AWS checks require one unambiguous access key ID and secret pair in the same file; temporary credentials also require `AWS_SESSION_TOKEN` in that file. No ambient AWS credentials are used. Stripe publishable keys and providers without a live adapter are not sent. Checks are sequential and spaced at least 250 ms apart, with a five-second request timeout, no redirects, and no retries. A failed check is reported as not verified, not as proof the key is invalid; live results do not change offline severity or exit-code rules.

## What It Detects (v0.1)

| Category | Examples |
| --- | --- |
| **Stripe** | `sk_live_` (Critical), `rk_live_` (Medium), `sk_test_` / `rk_test_` (Low), `pk_*` (Info / publishable) |
| **Razorpay** | `rzp_live_` / `rzp_test_` Checkout key IDs (Info / publishable); key secrets in Razorpay secret variables (High) |
| **PayPal** | REST access tokens starting with `A21AA` (High) |
| **Paddle** | `pdl_live_apikey_` (High), `pdl_sdbx_apikey_` (Low), and Paddle.js client tokens in Paddle client token variables (Info / publishable) |
| **Lemon Squeezy** | API key JWTs in `LEMONSQUEEZY_API_KEY` or `LEMON_SQUEEZY_API_KEY` variables (High; Low when expired) |
| **GitHub** | `ghp_` classic PAT (High), `github_pat_` fine-grained (Medium), `gho_` / `ghu_` / `ghs_` (Medium) |
| **AWS** | `AKIA` long-term IAM key (High), `ASIA` temporary STS key (Medium), paired with `AWS_SECRET_ACCESS_KEY` |
| **OpenAI** | `sk-admin-` (Critical), `sk-proj-` / `sk-svcacct-` / legacy `sk-` (High) |
| **Anthropic** | `sk-ant-admin*` (Critical), `sk-ant-api*` (High) |
| **Supabase** | `service_role` JWT & `sb_secret_` (Critical), `anon` JWT & `sb_publishable_` (Info / publishable) |
| **Google / Firebase** | `AQ.…` authorization keys bound to a service account (High); `AIza…` API keys (Medium), or Firebase Web API keys under names containing `FIREBASE` (Info / publishable) |
| **Slack** | `xoxp-` user token (High), `xoxb-` bot token & `xapp-` app token (Medium) |
| **Twilio** | `AC…` Account SID, `SK…` API Key SID, paired with `TWILIO_AUTH_TOKEN` (High) |
| **SendGrid** | `SG.…` API keys (High) |
| **Resend** | `re_…` API keys (High); use Sending access restricted to one verified domain |
| **Upstash** | Redis REST, QStash, and Vector REST tokens (High); pairs with matching REST URL variables in the same file when present; use read-only credentials where possible |
| **X / Twitter** | App-only bearer tokens (Medium); API keys (Low), API key secrets and user access tokens (High) identified by X/Twitter variable names |
| **Clerk** | Secret keys in Clerk secret-key variables (High) and publishable keys that encode a Frontend API host (Info / publishable) |
| **Cloudflare** | `cfk_` global keys (Critical), `cfut_` user or `cfat_` account tokens (High) |
| **Sentry** | `sntryu_` personal, `sntrys_` organization, and `sntrym_` service account auth tokens (High); public DSNs are not secrets |
| **PostHog** | `phx_` personal API keys (High), `phc_` project tokens (Info / publishable) |
| **Linear** | `lin_api_` personal keys and `lin_oauth_` access tokens (High) |
| **JWTs** | Offline base64 decoding of `role`, `scope`, `iss`, `aud`, `exp` (flags admin/wildcard/no-expiry tokens) |
| **Connection Strings** | `postgres://`, `mysql://`, `mongodb+srv://`, `redis://`, `amqp://`, `mssql://` (flags embedded passwords & superusers like `postgres`/`root`/`admin`) |
| **Public Prefixes** | `VITE_`, `NEXT_PUBLIC_`, `REACT_APP_`, `EXPO_PUBLIC_`, `PUBLIC_`, `NUXT_PUBLIC_`, `GATSBY_`, `ASTRO_PUBLIC_`, `SVELTE_APP_` |
| **Generic** | PEM private keys (Critical) and high-entropy secret-named variables (Medium, `likely`) |

## How `dotscope` Compares to Secret Scanners

Tools like **gitleaks** and **trufflehog** find secrets leaked into git commits and source code. `dotscope` is complementary: it inspects your local `.env` files *before* anything leaks, explains the real impact of each leaked key, catches browser-prefix exposure mistakes, and gives concrete smallest-safe-scope replacements.

## Architecture

```text
packages/
  core/   @dotscope/core — zero-dep, environment-agnostic parser, rules & analyzers
  cli/    @dotscope/cli  — Node CLI source (table, JSON, SARIF, exit codes & opt-in live checks)
docs/
  THREAT_MODEL.md
```

The root `dotscope` package bundles the CLI and core into one executable with no runtime dependencies.

## Development

### Landing page

The shareable landing page lives in [`site/`](./site/README.md) and deploys to
[GitHub Pages](https://swstica.github.io/dotscope/) after Pages is enabled with
GitHub Actions as its source. It uses static HTML, CSS, and JavaScript with no
build step or external assets.

### CLI

```bash
npm install
npm run build
npm run typecheck
npm test
```

## Security & License

- See [SECURITY.md](./SECURITY.md) and [docs/THREAT_MODEL.md](./docs/THREAT_MODEL.md) for our offline and redaction guarantees.
- Licensed under the [Apache License 2.0](./LICENSE).
