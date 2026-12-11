# dotscope

Local `.env` secret impact checker CLI that inspects secrets **offline by default** and suggests the smallest safe scope for every key.

- **Offline by default:** zero network requests, zero telemetry, zero runtime dependencies.
- **Never prints raw secrets:** every finding shows a redacted fingerprint (for example `sk_live_…4f2a`).
- **Actionable output:** tells you what each secret is, what an attacker could do with it, and how to replace it with a least-privilege key.
- **Browser exposure detection:** flags secrets placed under `VITE_`, `NEXT_PUBLIC_`, `REACT_APP_`, `EXPO_PUBLIC_`, `PUBLIC_`, and other client-bundled prefixes as `CRITICAL`, while recognizing publishable keys (`pk_live_`, Supabase `anon`) as safe.

## Quick Start

With Node.js 22.12 or later, run directly from GitHub without cloning:

```bash
# Inspect .env* files in the current directory
npx github:swstica/dotscope

# Inspect specific files
npx github:swstica/dotscope .env .env.local

# Machine-readable JSON output
npx github:swstica/dotscope --json .env

# Fail CI on medium or higher findings (default: high)
npx github:swstica/dotscope --fail-on medium .env
```

Once dotscope is published to npm, the same commands will work with `npx dotscope`.

### Exit Codes

| Exit code | Meaning |
| --- | --- |
| `0` | Clean — no findings at or above `--fail-on` |
| `1` | One or more findings at or above `--fail-on` |
| `2` | CLI usage error or unreadable file |

### Options

| Flag | Description | Default |
| --- | --- | --- |
| `--json` | Output structured JSON report | `false` |
| `--live` | Opt in to read-only scope checks with supported providers | `false` |
| `--fail-on <level>` | Threshold for exit code `1` (`info`, `low`, `medium`, `high`, `critical`, `none`) | `high` |
| `--no-color` | Disable ANSI colors in terminal output | auto (`NO_COLOR` respected) |
| `-h, --help` | Show help message | — |
| `-v, --version` | Print CLI version | — |

### Live scope checks

Run `npx github:swstica/dotscope --live .env` to check supported credentials directly with their providers. This sends the detected credential only to its provider's fixed HTTPS endpoint, not to a dotscope backend. Each request is printed to stderr before sending (method and URL, never credentials), so `--json` still emits only JSON on stdout.

| Provider | Read-only request | What it verifies |
| --- | --- | --- |
| GitHub | `GET https://api.github.com/user` | Token access and reported OAuth scopes; fine-grained repository permissions are not available here |
| AWS | `POST https://sts.amazonaws.com/` (`GetCallerIdentity`) | Account and principal ARN, not IAM policies |
| Stripe | `GET https://api.stripe.com/v1/account` | Account and key mode; restricted-key permissions are not available |
| Slack | `POST https://slack.com/api/auth.test` | Workspace, user or bot, and OAuth scopes when reported |
| OpenAI | `GET https://api.openai.com/v1/models` | Key access to the models endpoint, not other permissions |

AWS checks require one unambiguous access key ID and secret pair in the same file; temporary credentials also require `AWS_SESSION_TOKEN` in that file. No ambient AWS credentials are used. Stripe publishable keys and providers without a live adapter are not sent. Checks are sequential and spaced at least 250 ms apart, with a five-second request timeout, no redirects, and no retries. A failed check is reported as not verified, not as proof the key is invalid; live results do not change offline severity or exit-code rules.

## What It Detects (v0.1)

| Category | Examples |
| --- | --- |
| **Stripe** | `sk_live_` (Critical), `rk_live_` (Medium), `sk_test_` / `rk_test_` (Low), `pk_*` (Info / publishable) |
| **GitHub** | `ghp_` classic PAT (High), `github_pat_` fine-grained (Medium), `gho_` / `ghu_` / `ghs_` (Medium) |
| **AWS** | `AKIA` long-term IAM key (High), `ASIA` temporary STS key (Medium), paired with `AWS_SECRET_ACCESS_KEY` |
| **OpenAI** | `sk-admin-` (Critical), `sk-proj-` / `sk-svcacct-` / legacy `sk-` (High) |
| **Anthropic** | `sk-ant-admin*` (Critical), `sk-ant-api*` (High) |
| **Supabase** | `service_role` JWT & `sb_secret_` (Critical), `anon` JWT & `sb_publishable_` (Info / publishable) |
| **Google / Firebase** | `AIza…` API keys (Medium); Firebase Web API keys under names containing `FIREBASE` (Info / publishable) |
| **Slack** | `xoxp-` user token (High), `xoxb-` bot token & `xapp-` app token (Medium) |
| **Twilio** | `AC…` Account SID, `SK…` API Key SID, paired with `TWILIO_AUTH_TOKEN` (High) |
| **SendGrid** | `SG.…` API keys (High) |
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
  cli/    @dotscope/cli  — Node CLI source (table + JSON + exit codes + opt-in live checks)
docs/
  THREAT_MODEL.md
```

The root `dotscope` package bundles the CLI and core into one executable with no runtime dependencies.

## Development

```bash
npm install
npm run build
npm run typecheck
npm test
```

## Security & License

- See [SECURITY.md](./SECURITY.md) and [docs/THREAT_MODEL.md](./docs/THREAT_MODEL.md) for our offline and redaction guarantees.
- Licensed under the [Apache License 2.0](./LICENSE).
