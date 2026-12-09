const KNOWN_PREFIXES = [
  "sk-ant-admin01-",
  "sk-ant-api03-",
  "sk-ant-admin-",
  "sk-ant-api-",
  "github_pat_",
  "sk-svcacct-",
  "sk-admin-",
  "sb_secret_",
  "sb_publishable_",
  "sk-proj-",
  "sk_live_",
  "sk_test_",
  "rk_live_",
  "rk_test_",
  "pk_live_",
  "pk_test_",
  "xoxb-",
  "xoxp-",
  "xapp-",
  "xoxa-",
  "ghp_",
  "gho_",
  "ghu_",
  "ghs_",
  "ghr_",
  "AKIA",
  "ASIA",
  "AIza",
  "SG.",
  "SK",
  "AC",
  "sk-",
];

/**
 * Redact a secret value into a safe fingerprint that never exposes the full credential.
 */
export function redactSecret(value: string): string {
  const trimmed = value.trim();
  if (trimmed.length === 0) {
    return "(empty)";
  }

  // PEM private key block
  const pemMatch = trimmed.match(/^-----BEGIN ([A-Z0-9 ]+PRIVATE KEY)-----/);
  if (pemMatch) {
    return `-----BEGIN ${pemMatch[1]}----- [redacted]`;
  }

  // Connection string with credentials (protocol://user:pass@host...)
  // Match greedily up to the last '@' in the authority so passwords containing '@' are fully redacted.
  const connMatch = trimmed.match(
    /^([a-zA-Z][a-zA-Z0-9+.-]*:\/\/)([^:@/\s]+):(\S+)@([^/@\s]+.*)$/
  );
  if (connMatch) {
    const [, proto, user, , rest] = connMatch;
    return `${proto}${user}:****@${rest}`;
  }

  // Known provider prefix
  for (const prefix of KNOWN_PREFIXES) {
    if (trimmed.startsWith(prefix)) {
      const remainder = trimmed.length - prefix.length;
      if (remainder >= 10) {
        const suffix = trimmed.slice(-4);
        return `${prefix}…${suffix}`;
      }
      return `${prefix}****`;
    }
  }

  // JWT (eyJ...header.payload.sig)
  if (trimmed.startsWith("eyJ") && trimmed.split(".").length === 3) {
    const suffix = trimmed.slice(-4);
    return `eyJ…${suffix}`;
  }

  // Short values: never show partial characters
  if (trimmed.length < 12) {
    return "****";
  }

  // General secret: first 4 + ellipsis + last 4
  return `${trimmed.slice(0, 4)}…${trimmed.slice(-4)}`;
}

/**
 * Scrub any known raw secret values from an error message or log string.
 */
export function redactText(text: string, secrets: readonly string[]): string {
  let result = text;
  for (const secret of secrets) {
    if (secret.length >= 6 && result.includes(secret)) {
      result = result.split(secret).join(redactSecret(secret));
    }
  }
  return result;
}
