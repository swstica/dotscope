# dotscope

Local `.env` blast-radius checker CLI that inspects secrets **100% offline** and suggests the smallest safe scope for every key.

- **Offline by default:** zero network requests, zero telemetry, zero runtime dependencies.
- **Never prints raw secrets:** every finding shows a redacted fingerprint (for example `sk_live_…4f2a`).
- **Actionable output:** tells you what each secret is, what an attacker could do with it, and how to replace it with a least-privilege key.
- **Browser exposure detection:** flags secrets placed under `VITE_`, `NEXT_PUBLIC_`, `REACT_APP_`, `EXPO_PUBLIC_`, `PUBLIC_`, and other client-bundled prefixes as `CRITICAL`, while recognizing publishable keys (`pk_live_`, Supabase `anon`) as safe.

## Quick Start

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
| `--fail-on <level>` | Threshold for exit code `1` (`info`, `low`, `medium`, `high`, `critical`, `none`) | `high` |
| `--no-color` | Disable ANSI colors in terminal output | auto (`NO_COLOR` respected) |
| `-h, --help` | Show help message | — |
| `-v, --version` | Print CLI version | — |

## What It Detects (v0.1)

| Category | Examples |
| --- | --- |
| **Stripe** | `sk_live_` (Critical), `rk_live_` (Medium), `sk_test_` / `rk_test_` (Low), `pk_*` (Info / publishable) |
| **GitHub** | `ghp_` classic PAT (High), `github_pat_` fine-grained (Medium), `gho_` / `ghu_` / `ghs_` (Medium) |
| **AWS** | `AKIA` long-term IAM key (High), `ASIA` temporary STS key (Medium), paired with `AWS_SECRET_ACCESS_KEY` |
| **OpenAI** | `sk-admin-` (Critical), `sk-proj-` / `sk-svcacct-` / legacy `sk-` (High) |
| **Anthropic** | `sk-ant-admin*` (Critical), `sk-ant-api*` (High) |
| **Supabase** | `service_role` JWT & `sb_secret_` (Critical), `anon` JWT & `sb_publishable_` (Info / publishable) |
| **Google / Firebase** | `AIza…` API keys (Medium) |
| **Slack** | `xoxp-` user token (High), `xoxb-` bot token & `xapp-` app token (Medium) |
| **Twilio** | `AC…` Account SID, `SK…` API Key SID, paired with `TWILIO_AUTH_TOKEN` (High) |
| **SendGrid** | `SG.…` API keys (High) |
| **JWTs** | Offline base64 decoding of `role`, `scope`, `iss`, `aud`, `exp` (flags admin/wildcard/no-expiry tokens) |
| **Connection Strings** | `postgres://`, `mysql://`, `mongodb+srv://`, `redis://`, `amqp://`, `mssql://` (flags embedded passwords & superusers like `postgres`/`root`/`admin`) |
| **Public Prefixes** | `VITE_`, `NEXT_PUBLIC_`, `REACT_APP_`, `EXPO_PUBLIC_`, `PUBLIC_`, `NUXT_PUBLIC_`, `GATSBY_`, `ASTRO_PUBLIC_`, `SVELTE_APP_` |
| **Generic** | PEM private keys (Critical) and high-entropy secret-named variables (Medium, `likely`) |

## How `dotscope` Compares to Secret Scanners

Tools like **gitleaks** and **trufflehog** find secrets leaked into git commits and source code. `dotscope` is complementary: it inspects your local `.env` files *before* anything leaks, explains the real blast radius of each key, catches browser-prefix exposure mistakes, and gives concrete smallest-safe-scope replacements.

## Architecture

```text
packages/
  core/   @dotscope/core — zero-dep, environment-agnostic parser, rules & analyzers
  cli/    dotscope       — zero-dep Node CLI (table + JSON + exit codes)
docs/
  THREAT_MODEL.md
```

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
