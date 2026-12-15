const KNOWN_PREFIXES = [
  "sk-ant-admin01-",
  "sk-ant-api03-",
  "sk-ant-admin-",
  "sk-ant-api-",
  "github_pat_",
  "lin_oauth_",
  "lin_api_",
  "sntryu_",
  "sntrys_",
  "sntrym_",
  "sk-svcacct-",
  "sk-admin-",
  "sb_secret_",
  "sb_publishable_",
  "sk-proj-",
  "pdl_live_apikey_",
  "pdl_sdbx_apikey_",
  "rzp_live_",
  "rzp_test_",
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
  "AQ.",
  "cfk_",
  "cfut_",
  "cfat_",
  "phx_",
  "phc_",
  "A21AA",
  "re_",
  "AAAAAAAAAAAAAAAAAAAAAA",
  "eyJVc2VySUQiOi",
  "SG.",
  "SK",
  "AC",
  "sk-",
];

const SENSITIVE_QUERY_PARAM =
  /(^|[?&])(password|sslpassword|pass|passphrase|pwd|secret|token|access_token)=([^&#]*)/gi;

function redactConnectionString(trimmed: string): string | null {
  const protoMatch = trimmed.match(/^([a-zA-Z][a-zA-Z0-9+.-]*:\/\/)(.+)$/);
  if (!protoMatch) {
    return null;
  }
  const [, proto, remainder] = protoMatch;
  if (!proto || !remainder) return null;

  // Separate authority from path/query/hash
  const pathStart = remainder.search(/[/?#]/);
  const authority = pathStart === -1 ? remainder : remainder.slice(0, pathStart);
  const tail = pathStart === -1 ? "" : remainder.slice(pathStart);

  let changed = false;
  let redactedAuthority = authority;
  const atIdx = authority.lastIndexOf("@");
  if (atIdx !== -1) {
    const userinfo = authority.slice(0, atIdx);
    const hosts = authority.slice(atIdx + 1);
    const colonIdx = userinfo.indexOf(":");
    if (colonIdx !== -1) {
      const user = userinfo.slice(0, colonIdx);
      redactedAuthority = `${user}:****@${hosts}`;
      changed = true;
    }
  }

  const redactedTail = tail.replace(
    SENSITIVE_QUERY_PARAM,
    (_match, sep: string, key: string) => {
      changed = true;
      return `${sep}${key}=****`;
    }
  );

  if (!changed) {
    return null;
  }
  return `${proto}${redactedAuthority}${redactedTail}`;
}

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

  // Connection string with credentials (userinfo password and/or sensitive query params)
  const redactedConn = redactConnectionString(trimmed);
  if (redactedConn) {
    return redactedConn;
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
