# Security Policy

## Core Security Guarantees

`dotscope` inspects `.env` files, which are among the most sensitive files in any project. Its design enforces four non-negotiable guarantees:

1. **Offline by default.** `dotscope` makes zero network requests unless `--live` is explicitly enabled. Live checks contact only [allowlisted read-only provider endpoints](./README.md#live-scope-checks). `@dotscope/core` has zero runtime dependencies and does not access the network, filesystem, or environment variables.
2. **Zero telemetry.** No analytics, crash reporters, or outbound beacons exist anywhere in the codebase.
3. **Never print raw secrets.** Every finding displays a redacted fingerprint (for example, `sk_live_…4f2a`), never the full secret value, including in JSON output and error messages.
4. **Minimal dependency surface.** Both `@dotscope/core` and the `dotscope` CLI ship with zero runtime dependencies.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately through [GitHub Security Advisories](https://github.com/swstica/dotscope/security/advisories/new) on this repository.

Please include:
- A description of the vulnerability and its potential impact (e.g., secret leakage in output, ReDoS in a provider rule, parser bypass).
- Steps to reproduce with synthetic (never real) test values.
- Any suggested fix if you have one.

We aim to acknowledge reports within 48 hours and provide a remediation plan within 7 days.

## Supported Versions

| Version | Supported |
| --- | --- |
| 0.1.x | Yes |
