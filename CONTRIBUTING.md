# Contributing to dotscope

Thank you for helping make `.env` blast-radius analysis safer and more accurate.

## Local Development

Requirements: Node.js 20+ and npm 10+.

```bash
npm install
npm run build
npm test
npm run typecheck
```

## Adding or Updating a Provider Rule

Provider rules live in `packages/core/src/rules/providers.ts`. Each rule must include:

- A stable `id`, `provider`, `keyType`, `severity`, `confidence`, and `secretClass` (`secret` vs `publishable`)
- Clear plain-English `blastRadius` and `smallestSafeScope` recommendations
- Concrete `fixSteps` (3–5 short steps), a `createKeyUrl`, and a `revokeKeyUrl`
- `docUrl` (official provider documentation URL) and `lastVerified` (`YYYY-MM-DD`)
- Positive and negative test cases in `packages/core/test/rules.test.ts`

### Rules for Test Fixtures

- **Never commit real credentials.**
- Construct synthetic secret values in tests (or use obviously dummy values) so test files never trigger secret scanners or push protection.
- False positives on publishable keys (such as Stripe `pk_*` or Supabase `anon` keys) are treated as bugs.
