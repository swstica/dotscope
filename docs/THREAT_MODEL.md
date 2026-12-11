# Threat Model

`dotscope` reads `.env` files containing production and development secrets. Because the tool handles high-value credentials, it must itself be treated as a security-sensitive surface.

## Assets

- Raw credential values inside local `.env*` files
- Developer workstation integrity and CI runner environments
- Trust in reported severities and remediation advice

## Security Boundaries and Controls

### 1. Offline by Default; Allowlisted Live Requests
- **Threat:** Exfiltration of `.env` contents over the network by the tool or a compromised dependency.
- **Control:** `@dotscope/core` is environment-agnostic (no filesystem, network, or process access). The CLI makes no requests by default. With explicit `--live`, it sends credentials only to hard-coded HTTPS host, endpoint, and method combinations. The two POST operations (AWS `GetCallerIdentity` and Slack `auth.test`) are read-only. The CLI announces each request without credentials, refuses redirects, rate limits requests, applies timeouts, and never retries.

### 2. Secret Redaction
- **Threat:** Accidental exposure of raw secrets in terminal scrollback, CI logs, JSON reports, or error stack traces.
- **Control:** Findings display a redacted value, such as a short fingerprint (`sk_live_…4f2a`) or a mask (`****`). For connection strings, redaction masks passwords in URL userinfo and supported password query parameters.
- JSON reports retain diagnostic metadata, including file and variable names, selected decoded JWT claims (role, scope, issuer, audience, and expiration), and database host, username, and database name. This metadata can still identify users or internal systems. Review reports before sharing them or retaining them in CI logs.
- Live checks report only selected response fields, suppress reflected request credentials, and do not print provider error bodies or exception details.

### 3. Regular Expression Denial of Service (ReDoS)
- **Threat:** Crafted `.env` values causing catastrophic backtracking in provider rules.
- **Control:** Provider matchers use anchored prefix checks and linear-time patterns without nested quantifiers.

### 4. Supply Chain
- **Threat:** Malicious transitive dependencies or compromised CI actions.
- **Control:**
  - Zero runtime dependencies in published packages.
  - Lockfile committed and installed via `npm ci` in CI.
  - GitHub Actions pinned by full commit SHA.
  - Planned npm releases will use `--provenance` and 2FA.

### 5. Honest Confidence & False Reassurance
- **Threat:** Overstating certainty or silently misclassifying a high-risk key as safe.
- **Control:**
  - Every finding carries an explicit confidence level (`certain` for unambiguous format/prefix matches, `likely` for heuristic matches, `verified` for a successful live check). A successful check verifies only what that endpoint reports, not all of the credential's permissions.
  - Where a provider does not encode scopes in the key format (e.g., Stripe `rk_live_`, GitHub `github_pat_`), the finding explicitly states that exact scopes cannot be verified offline.
  - Any `secret`-class value under a browser-exposed prefix (`VITE_`, `NEXT_PUBLIC_`, `REACT_APP_`, `EXPO_PUBLIC_`, `PUBLIC_`, `NUXT_PUBLIC_`, `GATSBY_`, `ASTRO_PUBLIC_`, `SVELTE_APP_`) is escalated to `critical`.
