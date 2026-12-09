# Threat Model

`dotscope` reads `.env` files containing production and development secrets. Because the tool handles high-value credentials, it must itself be treated as a security-sensitive surface.

## Assets

- Raw credential values inside local `.env*` files
- Developer workstation integrity and CI runner environments
- Trust in reported severities and remediation advice

## Security Boundaries and Controls

### 1. Zero Network Activity (v0.1 Offline Engine)
- **Threat:** Exfiltration of `.env` contents over the network by the tool or a compromised dependency.
- **Control:** `@dotscope/core` and `dotscope` CLI have **zero runtime dependencies** and make zero network calls. `@dotscope/core` is environment-agnostic (no `node:fs`, no `node:http`, no `process`).

### 2. Secret Redaction
- **Threat:** Accidental exposure of raw secrets in terminal scrollback, CI logs, JSON reports, or error stack traces.
- **Control:** All report fields pass through `redactSecret()`, emitting only a short non-sensitive fingerprint (e.g., `sk_live_…4f2a` or `****` for short values). Connection strings redact embedded passwords before inclusion in any finding. Raw secret values are never written to disk or stdout/stderr.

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
  - Every finding carries an explicit confidence level (`certain` for unambiguous format/prefix matches, `likely` for heuristic matches).
  - Where a provider does not encode scopes in the key format (e.g., Stripe `rk_live_`, GitHub `github_pat_`), the finding explicitly states that exact scopes cannot be verified offline.
  - Any `secret`-class value under a browser-exposed prefix (`VITE_`, `NEXT_PUBLIC_`, `REACT_APP_`, `EXPO_PUBLIC_`, `PUBLIC_`, `NUXT_PUBLIC_`, `GATSBY_`, `ASTRO_PUBLIC_`, `SVELTE_APP_`) is escalated to `critical`.
