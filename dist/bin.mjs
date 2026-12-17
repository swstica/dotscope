#!/usr/bin/env node

// packages/cli/dist/index.js
import { readdirSync, readFileSync as readFileSync2, statSync } from "node:fs";
import { basename, relative as relative2, resolve as resolve2 } from "node:path";
import { parseArgs } from "node:util";

// packages/core/dist/parser.js
var KEY_REGEX = /^[A-Za-z_][A-Za-z0-9_.-]*$/;
var MAX_INTERPOLATED_LENGTH = 65536;
function stripBom(input) {
  return input.charCodeAt(0) === 65279 ? input.slice(1) : input;
}
function unescapeDoubleQuoted(raw) {
  let out = "";
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i];
    if (ch === "\\" && i + 1 < raw.length) {
      const next = raw[i + 1];
      switch (next) {
        case "n":
          out += "\n";
          i++;
          break;
        case "r":
          out += "\r";
          i++;
          break;
        case "t":
          out += "	";
          i++;
          break;
        case '"':
          out += '"';
          i++;
          break;
        case "\\":
          out += "\\";
          i++;
          break;
        case "$":
          out += "\\$";
          i++;
          break;
        default:
          out += ch;
          break;
      }
    } else {
      out += ch;
    }
  }
  return out;
}
function stripInlineComment(raw) {
  const hashIdx = raw.indexOf("#");
  if (hashIdx !== -1) {
    return raw.slice(0, hashIdx).trimEnd();
  }
  return raw.trimEnd();
}
function interpolateValue(value, envMap, visiting, refs) {
  let out = "";
  let truncated = false;
  let i = 0;
  const append = (chunk) => {
    if (out.length + chunk.length > MAX_INTERPOLATED_LENGTH) {
      out += chunk.slice(0, Math.max(0, MAX_INTERPOLATED_LENGTH - out.length));
      truncated = true;
      return false;
    }
    out += chunk;
    return true;
  };
  while (i < value.length) {
    if (value[i] === "\\" && value[i + 1] === "$") {
      if (!append("$"))
        break;
      i += 2;
      continue;
    }
    if (value[i] === "$") {
      if (value[i + 1] === "{") {
        const closeIdx = value.indexOf("}", i + 2);
        if (closeIdx !== -1) {
          const expr = value.slice(i + 2, closeIdx);
          let varName = expr;
          let fallback;
          let fallbackOnEmpty = false;
          const colonDashIdx = expr.indexOf(":-");
          const dashIdx = expr.indexOf("-");
          if (colonDashIdx !== -1) {
            varName = expr.slice(0, colonDashIdx);
            fallback = expr.slice(colonDashIdx + 2);
            fallbackOnEmpty = true;
          } else if (dashIdx !== -1) {
            varName = expr.slice(0, dashIdx);
            fallback = expr.slice(dashIdx + 1);
          }
          if (KEY_REGEX.test(varName)) {
            refs.add(varName);
            const hasVar = envMap.has(varName);
            const resolved = envMap.get(varName);
            if (!visiting.has(varName) && hasVar && (!fallbackOnEmpty || resolved !== "")) {
              if (!append(resolved ?? ""))
                break;
            } else if (fallback !== void 0) {
              if (!append(fallback))
                break;
            }
            i = closeIdx + 1;
            continue;
          }
        }
      } else {
        const match2 = value.slice(i + 1).match(/^([A-Za-z_][A-Za-z0-9_]*)/);
        if (match2?.[1]) {
          const varName = match2[1];
          refs.add(varName);
          if (!visiting.has(varName) && envMap.has(varName)) {
            if (!append(envMap.get(varName) ?? ""))
              break;
          }
          i += 1 + varName.length;
          continue;
        }
      }
    }
    if (!append(value[i] ?? ""))
      break;
    i++;
  }
  return { value: out, truncated };
}
function parseEnv(content) {
  const normalized = stripBom(content).replace(/\r\n/g, "\n").replace(/\r/g, "\n");
  const lines = normalized.split("\n");
  const entries = [];
  const warnings = [];
  let i = 0;
  while (i < lines.length) {
    const startLine = i + 1;
    const rawLine = lines[i] ?? "";
    const trimmed = rawLine.trim();
    if (trimmed === "" || trimmed.startsWith("#")) {
      i++;
      continue;
    }
    let working = trimmed;
    let exported = false;
    if (/^export\s+/.test(working)) {
      exported = true;
      working = working.replace(/^export\s+/, "");
    }
    const eqIdx = working.indexOf("=");
    if (eqIdx === -1) {
      warnings.push({
        line: startLine,
        message: `Skipping malformed line without '='`
      });
      i++;
      continue;
    }
    const key = working.slice(0, eqIdx).trim();
    if (!KEY_REGEX.test(key)) {
      warnings.push({
        line: startLine,
        message: "Skipping invalid variable name"
      });
      i++;
      continue;
    }
    const afterEq = working.slice(eqIdx + 1).trimStart();
    let quoteStyle = "none";
    let rawValue = "";
    let value = "";
    let endLine = startLine;
    const firstChar = afterEq[0];
    if (firstChar === '"' || firstChar === "'" || firstChar === "`") {
      quoteStyle = firstChar === '"' ? "double" : firstChar === "'" ? "single" : "backtick";
      const quoteChar = firstChar;
      let acc = "";
      let closed = false;
      let cursorLine = i;
      let segment = afterEq.slice(1);
      while (cursorLine < lines.length) {
        let j = 0;
        while (j < segment.length) {
          const ch = segment[j];
          if (ch === "\\" && quoteStyle === "double" && j + 1 < segment.length) {
            acc += ch + segment[j + 1];
            j += 2;
            continue;
          }
          if (ch === quoteChar) {
            closed = true;
            const trailing = segment.slice(j + 1).trim();
            if (trailing.length > 0 && !trailing.startsWith("#")) {
              warnings.push({
                line: cursorLine + 1,
                message: `Unexpected trailing characters after closing quote for ${key}`
              });
            }
            break;
          }
          acc += ch;
          j++;
        }
        if (closed) {
          endLine = cursorLine + 1;
          i = cursorLine + 1;
          break;
        }
        cursorLine++;
        if (cursorLine < lines.length) {
          acc += "\n";
          segment = lines[cursorLine] ?? "";
        }
      }
      if (!closed) {
        warnings.push({
          line: startLine,
          message: `Unterminated ${quoteStyle}-quoted value for ${key}`
        });
        endLine = lines.length;
        i = lines.length;
      }
      rawValue = acc;
      value = quoteStyle === "double" ? unescapeDoubleQuoted(acc) : acc;
    } else {
      rawValue = stripInlineComment(afterEq);
      value = rawValue;
      i++;
    }
    entries.push({
      key,
      value,
      rawValue,
      line: startLine,
      endLine,
      quoteStyle,
      exported
    });
  }
  const envMap = /* @__PURE__ */ new Map();
  for (const entry of entries) {
    if (entry.quoteStyle !== "single" && entry.value.includes("$")) {
      const refs = /* @__PURE__ */ new Set();
      const visiting = /* @__PURE__ */ new Set([entry.key]);
      const interpolated = interpolateValue(entry.value, envMap, visiting, refs);
      entry.value = interpolated.value;
      if (interpolated.truncated) {
        warnings.push({
          line: entry.line,
          message: `Truncated interpolated value for ${entry.key} (exceeded ${MAX_INTERPOLATED_LENGTH} chars)`
        });
      }
      if (refs.size > 0) {
        entry.interpolatedFrom = [...refs];
      }
    }
    envMap.set(entry.key, entry.value);
  }
  return { entries, warnings };
}

// packages/core/dist/redact.js
var KNOWN_PREFIXES = [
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
  "sk-"
];
var SENSITIVE_QUERY_PARAM = /(^|[?&])(password|sslpassword|pass|passphrase|pwd|secret|token|access_token)=([^&#]*)/gi;
function redactConnectionString(trimmed) {
  const protoMatch = trimmed.match(/^([a-zA-Z][a-zA-Z0-9+.-]*:\/\/)(.+)$/);
  if (!protoMatch) {
    return null;
  }
  const [, proto, remainder] = protoMatch;
  if (!proto || !remainder)
    return null;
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
  const redactedTail = tail.replace(SENSITIVE_QUERY_PARAM, (_match, sep4, key) => {
    changed = true;
    return `${sep4}${key}=****`;
  });
  if (!changed) {
    return null;
  }
  return `${proto}${redactedAuthority}${redactedTail}`;
}
function redactSecret(value) {
  const trimmed = value.trim();
  if (trimmed.length === 0) {
    return "(empty)";
  }
  const pemMatch = trimmed.match(/^-----BEGIN ([A-Z0-9 ]+PRIVATE KEY)-----/);
  if (pemMatch) {
    return `-----BEGIN ${pemMatch[1]}----- [redacted]`;
  }
  const redactedConn = redactConnectionString(trimmed);
  if (redactedConn) {
    return redactedConn;
  }
  for (const prefix2 of KNOWN_PREFIXES) {
    if (trimmed.startsWith(prefix2)) {
      const remainder = trimmed.length - prefix2.length;
      if (remainder >= 10) {
        const suffix = trimmed.slice(-4);
        return `${prefix2}\u2026${suffix}`;
      }
      return `${prefix2}****`;
    }
  }
  if (trimmed.startsWith("eyJ") && trimmed.split(".").length === 3) {
    const suffix = trimmed.slice(-4);
    return `eyJ\u2026${suffix}`;
  }
  if (trimmed.length < 12) {
    return "****";
  }
  return `${trimmed.slice(0, 4)}\u2026${trimmed.slice(-4)}`;
}

// packages/core/dist/analyzers/heuristic.js
var SECRET_NAME_PATTERN = /(^|_)(SECRET|TOKEN|API_KEY|APIKEY|PRIVATE_KEY|PASSWORD|PASSWD|AUTH_KEY|AUTH_TOKEN|ACCESS_KEY|ACCESS_TOKEN|CLIENT_SECRET|SIGNING_KEY|ENCRYPTION_KEY|WEBHOOK_SECRET|MASTER_KEY|BEARER)$/i;
var IGNORE_NAME_PATTERN = /(^|_)(URL|URI|HOST|HOSTNAME|PORT|EMAIL|REGION|ENV|ENVIRONMENT|MODE|DEBUG|LOG_LEVEL|TIMEOUT|ENABLED|DISABLE|PATH|DIR|FILE|PUBLIC_KEY|PUBLISHABLE|VERSION|NAME|TITLE|LOCALE|TZ|TIMEZONE)$/i;
var PLACEHOLDER_PATTERNS = [
  /^(your|my|example|sample|test|dummy|fake|placeholder|changeme|replace[_-]?me|insert[_-]?here|todo|none|null|undefined|true|false)/i,
  /^<.*>$/,
  /^\$\{.*\}$/,
  /^x{6,}$/i,
  /^0{8,}$/,
  /^\*{4,}$/
];
function shannonEntropy(input) {
  if (input.length === 0)
    return 0;
  const counts = /* @__PURE__ */ new Map();
  for (const ch of input) {
    counts.set(ch, (counts.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / input.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}
function isPlaceholder(value) {
  const trimmed = value.trim();
  if (trimmed.length < 12)
    return true;
  if (/\s/.test(trimmed))
    return true;
  return PLACEHOLDER_PATTERNS.some((re) => re.test(trimmed));
}
function countCharClasses(value) {
  let classes = 0;
  if (/[a-z]/.test(value))
    classes++;
  if (/[A-Z]/.test(value))
    classes++;
  if (/[0-9]/.test(value))
    classes++;
  if (/[^A-Za-z0-9]/.test(value))
    classes++;
  return classes;
}
function analyzeHeuristic(entry, file) {
  if (IGNORE_NAME_PATTERN.test(entry.key)) {
    return null;
  }
  if (!SECRET_NAME_PATTERN.test(entry.key)) {
    return null;
  }
  if (isPlaceholder(entry.value)) {
    return null;
  }
  const trimmed = entry.value.trim();
  const entropy = shannonEntropy(trimmed);
  const classes = countCharClasses(trimmed);
  const looksSecret = trimmed.length >= 16 && entropy >= 3.2 || trimmed.length >= 12 && classes >= 3 && entropy >= 2.8;
  if (!looksSecret) {
    return null;
  }
  return {
    id: "heuristic-generic-secret",
    variable: entry.key,
    variables: [entry.key],
    file,
    line: entry.line,
    redactedValue: redactSecret(trimmed),
    provider: "Generic",
    keyType: "High-entropy secret (heuristic)",
    severity: "medium",
    baseSeverity: "medium",
    confidence: "likely",
    secretClass: "secret",
    publicExposure: false,
    impact: "Unrecognized credential with secret-like variable name and high entropy. If leaked, it could grant unauthorized access to whichever service consumes it.",
    smallestSafeScope: "Confirm which service uses this secret, scope it to minimum required permissions, and keep it out of client bundles and git history.",
    fixSteps: [
      "Verify which service or internal component reads this environment variable.",
      "Ensure the secret is never exposed under a public frontend prefix or committed to git.",
      "Rotate it with a newly generated high-entropy value if it was ever exposed."
    ],
    notes: [`Matched by variable name + Shannon entropy (${entropy.toFixed(2)} bits/char).`]
  };
}

// packages/core/dist/analyzers/jwt.js
var BASE64_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
function decodeBase64UrlToString(segment) {
  if (!/^[A-Za-z0-9_-]+$/.test(segment)) {
    return null;
  }
  const padded = segment.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(segment.length / 4) * 4, "=");
  const bytes = [];
  for (let i = 0; i < padded.length; i += 4) {
    const c1 = BASE64_CHARS.indexOf(padded[i] ?? "");
    const c2 = BASE64_CHARS.indexOf(padded[i + 1] ?? "");
    const c3 = padded[i + 2] === "=" ? -1 : BASE64_CHARS.indexOf(padded[i + 2] ?? "");
    const c4 = padded[i + 3] === "=" ? -1 : BASE64_CHARS.indexOf(padded[i + 3] ?? "");
    if (c1 === -1 || c2 === -1 || padded[i + 2] !== "=" && c3 === -1 || padded[i + 3] !== "=" && c4 === -1) {
      return null;
    }
    bytes.push(c1 << 2 | c2 >> 4);
    if (c3 !== -1) {
      bytes.push((c2 & 15) << 4 | c3 >> 2);
    }
    if (c4 !== -1) {
      bytes.push((c3 & 3) << 6 | c4);
    }
  }
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(new Uint8Array(bytes));
  } catch {
    return null;
  }
}
function decodeJwtInternal(token, nowMs = Date.now()) {
  const parts = token.trim().split(".");
  if (parts.length !== 3) {
    return null;
  }
  const [headerSeg, payloadSeg, sigSeg] = parts;
  if (!headerSeg || !payloadSeg || !sigSeg) {
    return null;
  }
  const headerStr = decodeBase64UrlToString(headerSeg);
  const payloadStr = decodeBase64UrlToString(payloadSeg);
  if (!headerStr || !payloadStr) {
    return null;
  }
  let header;
  let payload;
  try {
    header = JSON.parse(headerStr);
    payload = JSON.parse(payloadStr);
  } catch {
    return null;
  }
  if (typeof header !== "object" || header === null || Array.isArray(header) || typeof payload !== "object" || payload === null || Array.isArray(payload)) {
    return null;
  }
  const h = header;
  const p = payload;
  if (typeof h.alg !== "string" && typeof h.typ !== "string") {
    return null;
  }
  const exp = typeof p.exp === "number" ? p.exp : void 0;
  const nowSec = Math.floor(nowMs / 1e3);
  const oneYearSec = 365 * 24 * 60 * 60;
  const isExpired = exp !== void 0 ? exp < nowSec : false;
  const missingExp = exp === void 0;
  const expiresFarFuture = exp !== void 0 ? exp - nowSec > oneYearSec : false;
  const role = typeof p.role === "string" ? p.role : void 0;
  const scope = typeof p.scope === "string" ? p.scope : typeof p.scp === "string" ? p.scp : Array.isArray(p.scp) ? p.scp.filter((s) => typeof s === "string").join(" ") : void 0;
  const iss = typeof p.iss === "string" ? p.iss : void 0;
  const aud = typeof p.aud === "string" ? p.aud : Array.isArray(p.aud) ? p.aud.filter((a) => typeof a === "string") : void 0;
  return {
    meta: {
      alg: typeof h.alg === "string" ? h.alg : void 0,
      role,
      scope,
      iss,
      aud,
      exp,
      isExpired,
      expiresFarFuture,
      missingExp
    },
    hasSupabaseRef: typeof p.ref === "string"
  };
}
function decodeJwt(token, nowMs = Date.now()) {
  return decodeJwtInternal(token, nowMs)?.meta ?? null;
}
function analyzeJwt(entry, file, nowMs = Date.now()) {
  const decoded = decodeJwtInternal(entry.value, nowMs);
  if (!decoded) {
    return null;
  }
  const jwt = decoded.meta;
  const isSupabase = jwt.iss === "supabase" || (jwt.iss?.toLowerCase().includes("supabase") ?? false) || decoded.hasSupabaseRef && (jwt.role === "service_role" || jwt.role === "anon");
  if (isSupabase && jwt.role === "service_role") {
    return {
      id: "supabase-service-role-jwt",
      variable: entry.key,
      variables: [entry.key],
      file,
      line: entry.line,
      redactedValue: redactSecret(entry.value),
      provider: "Supabase",
      keyType: "Service-role JWT (role: service_role)",
      severity: "critical",
      baseSeverity: "critical",
      confidence: "certain",
      secretClass: "secret",
      publicExposure: false,
      impact: "Bypasses Supabase Row Level Security (RLS) completely. Anyone with this JWT can read, modify, and delete every table, storage bucket, and user in the project.",
      smallestSafeScope: "Keep strictly in trusted server code (Edge Functions / API routes). In browser/mobile clients, use the anon/publishable key paired with Row Level Security policies.",
      fixSteps: [
        "Verify this key is never referenced in frontend code or public env prefixes.",
        "Use the Supabase anon/publishable key in client apps and enforce RLS on all tables.",
        "Rotate the JWT secret / service_role key in Supabase Dashboard -> Project Settings -> API if leaked."
      ],
      createKeyUrl: "https://supabase.com/dashboard/project/_/settings/api",
      revokeKeyUrl: "https://supabase.com/dashboard/project/_/settings/api",
      docUrl: "https://supabase.com/docs/guides/api/api-keys",
      lastVerified: "2026-12-09",
      notes: jwt.expiresFarFuture ? ["JWT expires more than 1 year in the future (standard for Supabase project keys)."] : void 0,
      jwt
    };
  }
  if (isSupabase && jwt.role === "anon") {
    return {
      id: "supabase-anon-jwt",
      variable: entry.key,
      variables: [entry.key],
      file,
      line: entry.line,
      redactedValue: redactSecret(entry.value),
      provider: "Supabase",
      keyType: "Anon public JWT (role: anon)",
      severity: "info",
      baseSeverity: "info",
      confidence: "certain",
      secretClass: "publishable",
      publicExposure: false,
      impact: "Designed for public browser/mobile use. Security depends on Row Level Security (RLS) policies on your Supabase tables.",
      smallestSafeScope: "Safe in public frontend env vars as long as Row Level Security (RLS) is enabled on every table.",
      fixSteps: [
        "Confirm Row Level Security (RLS) is enabled on all public-schema tables in Supabase."
      ],
      createKeyUrl: "https://supabase.com/dashboard/project/_/settings/api",
      revokeKeyUrl: "https://supabase.com/dashboard/project/_/settings/api",
      docUrl: "https://supabase.com/docs/guides/api/api-keys",
      lastVerified: "2026-12-09",
      jwt
    };
  }
  const notes = [];
  const hasPrivilegedRole = jwt.role !== void 0 && /^(admin|superadmin|superuser|root|owner|service_role|system)$/i.test(jwt.role);
  const hasWildcardScope = jwt.scope !== void 0 && /(^|\s)(\*|all|admin|root|write:\*)(\s|$)/i.test(jwt.scope);
  let severity = "medium";
  if (hasPrivilegedRole || hasWildcardScope) {
    severity = "critical";
  } else if (jwt.missingExp || jwt.expiresFarFuture) {
    severity = "high";
  } else if (jwt.isExpired) {
    severity = "low";
  }
  if (jwt.role)
    notes.push(`JWT role claim: "${jwt.role}".`);
  if (jwt.scope)
    notes.push(`JWT scope claim: "${jwt.scope}".`);
  if (jwt.iss)
    notes.push(`JWT issuer: "${jwt.iss}".`);
  if (jwt.missingExp)
    notes.push("JWT has no exp (expiration) claim \u2014 it never expires.");
  if (jwt.expiresFarFuture)
    notes.push("JWT expires more than 1 year in the future.");
  if (jwt.isExpired)
    notes.push("JWT appears expired based on its exp claim.");
  const impact = hasPrivilegedRole ? `Privileged JWT (role: ${jwt.role}) grants administrative access to the target service${jwt.iss ? ` (${jwt.iss})` : ""}.` : hasWildcardScope ? `JWT carries broad/wildcard scopes (${jwt.scope}) on ${jwt.iss ?? "the target service"}.` : `Static JWT bearer token stored in .env${jwt.missingExp ? " with no expiration" : ""}. Anyone with it can authenticate as the token subject until revoked or expired.`;
  return {
    id: "generic-jwt",
    variable: entry.key,
    variables: [entry.key],
    file,
    line: entry.line,
    redactedValue: redactSecret(entry.value),
    provider: "JWT",
    keyType: hasPrivilegedRole ? `Privileged JWT (role: ${jwt.role})` : hasWildcardScope ? "Wildcard-scope JWT" : "Static JWT bearer token",
    severity,
    baseSeverity: severity,
    confidence: "certain",
    secretClass: "secret",
    publicExposure: false,
    impact,
    smallestSafeScope: "Mint short-lived JWTs (minutes/hours) at runtime with explicit exp and minimal scopes instead of storing static tokens in .env.",
    fixSteps: [
      "Replace static JWTs in .env with runtime token exchange (OAuth client credentials or short-lived service tokens).",
      "Ensure newly minted tokens include an exp claim and the narrowest role/scope required.",
      "Rotate the signing secret or revoke this token if it was exposed."
    ],
    notes: notes.length > 0 ? notes : void 0,
    jwt
  };
}

// packages/core/dist/rules/providers.js
var LAST_VERIFIED = "2026-12-09";
var PROVIDER_RULES = [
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
    impact: "Can authenticate to a Clerk instance's Backend API and read or administer users and sessions in that instance.",
    smallestSafeScope: "Keep the secret server-side, use a separate development instance outside production, and give clients only the publishable key.",
    fixSteps: [
      "Rotate the secret for the affected instance and review recent administrative activity."
    ],
    createKeyUrl: "https://dashboard.clerk.com/",
    revokeKeyUrl: "https://dashboard.clerk.com/",
    docUrl: "https://clerk.com/docs/guides/development/clerk-environment-variables",
    lastVerified: LAST_VERIFIED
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
    impact: "Identifies the Clerk Frontend API host. It does not authorize administrative Backend API calls.",
    smallestSafeScope: "Use the publishable key for the intended Clerk instance in frontend code; retain the secret key only on the server.",
    fixSteps: [
      "Verify that the production frontend points at the intended Clerk instance."
    ],
    createKeyUrl: "https://dashboard.clerk.com/",
    revokeKeyUrl: "https://dashboard.clerk.com/",
    docUrl: "https://clerk.com/docs/guides/how-clerk-works/overview",
    lastVerified: LAST_VERIFIED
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
    impact: "Full live Stripe account access: charge cards, issue refunds, read all customers and payouts, and modify billing settings.",
    smallestSafeScope: "Replace with a Stripe restricted key (rk_live_) scoped only to the exact resources your app calls (for example, Checkout Sessions: write, everything else None).",
    fixSteps: [
      "Open Stripe Dashboard -> Developers -> API keys -> Create restricted key.",
      "Grant only the minimum resource permissions your server needs (e.g., Checkout Sessions: write).",
      "Update your server .env with the new rk_live_ key and verify requests succeed.",
      "Roll or delete the unrestricted sk_live_ key once traffic has moved over."
    ],
    createKeyUrl: "https://dashboard.stripe.com/apikeys/create",
    revokeKeyUrl: "https://dashboard.stripe.com/apikeys",
    docUrl: "https://docs.stripe.com/keys",
    lastVerified: LAST_VERIFIED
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
    impact: "Scoped live Stripe API access. Exact permissions are not encoded in the key format, so the impact depends on what was granted in Stripe.",
    smallestSafeScope: "Audit the restricted key in Stripe and remove any write permissions your app does not actively call.",
    fixSteps: [
      "Open Stripe Dashboard -> Developers -> API keys and inspect this restricted key's permissions.",
      "Set unused resources (especially Refunds, Payouts, and Customers) to None.",
      "Rotate the key immediately if it was ever committed to git or exposed in logs."
    ],
    createKeyUrl: "https://dashboard.stripe.com/apikeys/create",
    revokeKeyUrl: "https://dashboard.stripe.com/apikeys",
    docUrl: "https://docs.stripe.com/keys#limit-access",
    lastVerified: LAST_VERIFIED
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
    impact: "Full access to Stripe test mode data (cannot charge real cards, but can read/modify test customers, webhooks, and test fixtures).",
    smallestSafeScope: "Keep out of client bundles and git history; use a test restricted key (rk_test_) if shared across developers.",
    fixSteps: [
      "Ensure this key is only in local/staging server environments and never in frontend variables.",
      "Roll the test key in Stripe Dashboard if it leaked publicly."
    ],
    createKeyUrl: "https://dashboard.stripe.com/test/apikeys",
    revokeKeyUrl: "https://dashboard.stripe.com/test/apikeys",
    docUrl: "https://docs.stripe.com/keys",
    lastVerified: LAST_VERIFIED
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
    impact: "Scoped access to Stripe test mode only. Cannot move real money, though it should remain server-side.",
    smallestSafeScope: "Keep server-side and rotate if committed to a public repo.",
    fixSteps: [
      "Verify this key stays out of browser-exposed env variables.",
      "Delete unused test restricted keys in Stripe Dashboard."
    ],
    createKeyUrl: "https://dashboard.stripe.com/test/apikeys",
    revokeKeyUrl: "https://dashboard.stripe.com/test/apikeys",
    docUrl: "https://docs.stripe.com/keys#limit-access",
    lastVerified: LAST_VERIFIED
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
    impact: "Designed to be public in browser/mobile clients. Can only tokenize payment details and identify your Stripe account.",
    smallestSafeScope: "No change needed \u2014 publishable keys are safe in frontend env variables.",
    fixSteps: [
      "No rotation required; confirm no secret key (sk_live_ or rk_live_) is placed alongside it in public prefixes."
    ],
    createKeyUrl: "https://dashboard.stripe.com/apikeys",
    revokeKeyUrl: "https://dashboard.stripe.com/apikeys",
    docUrl: "https://docs.stripe.com/keys",
    lastVerified: LAST_VERIFIED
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
    impact: "Broad account-wide GitHub access across every repository the token owner can reach (often full repo read/write, workflow edits, or org admin).",
    smallestSafeScope: "Replace with a fine-grained PAT (github_pat_) or GitHub App installation token limited to one repository, read-only Contents, and a 90-day expiry.",
    fixSteps: [
      "Open GitHub Settings -> Developer settings -> Personal access tokens -> Fine-grained tokens.",
      "Select 'Only select repositories' and pick the single repo needed.",
      "Grant only the required permission (e.g., Contents: Read-only) and set an expiration date.",
      "Swap the token in .env and delete the classic ghp_ token."
    ],
    createKeyUrl: "https://github.com/settings/personal-access-tokens/new",
    revokeKeyUrl: "https://github.com/settings/tokens",
    docUrl: "https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens",
    lastVerified: LAST_VERIFIED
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
    impact: "Scoped GitHub token. Exact repositories and permissions are not readable offline, so verify it is limited to the intended repo.",
    smallestSafeScope: "Confirm single-repository scope, read-only where possible, and <= 90-day expiration.",
    fixSteps: [
      "Review the token's repository access and permissions in GitHub Settings.",
      "Prefer a short-lived GitHub App installation token or OIDC in CI instead of a user PAT.",
      "Revoke and regenerate immediately if leaked."
    ],
    createKeyUrl: "https://github.com/settings/personal-access-tokens/new",
    revokeKeyUrl: "https://github.com/settings/personal-access-tokens",
    docUrl: "https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens",
    lastVerified: LAST_VERIFIED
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
    impact: "Acts as the authorized GitHub user for all OAuth scopes granted to the OAuth App across their accessible repositories.",
    smallestSafeScope: "Replace with a fine-grained PAT or GitHub App token scoped to specific repositories.",
    fixSteps: [
      "Audit authorized OAuth apps in GitHub Settings -> Applications.",
      "Replace long-lived gho_ tokens in .env with repo-scoped GitHub App tokens.",
      "Revoke the OAuth authorization if the token was exposed."
    ],
    createKeyUrl: "https://github.com/settings/apps",
    revokeKeyUrl: "https://github.com/settings/applications",
    docUrl: "https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/about-authentication-to-github#githubs-token-formats",
    lastVerified: LAST_VERIFIED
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
    impact: "GitHub App user-to-server or installation token with the app's configured permissions on installed repositories.",
    smallestSafeScope: "Generate short-lived installation tokens at runtime instead of storing them in .env files.",
    fixSteps: [
      "Verify the token is short-lived and not hardcoded in a static .env file.",
      "Review the GitHub App's permission set and remove unused write scopes."
    ],
    createKeyUrl: "https://github.com/settings/apps",
    revokeKeyUrl: "https://github.com/settings/installations",
    docUrl: "https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/about-authentication-to-github#githubs-token-formats",
    lastVerified: LAST_VERIFIED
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
    impact: "Long-lived AWS IAM credentials. Depending on attached policies (or root user), an attacker can read S3 buckets, spin up EC2/GPU instances, or take over the AWS account.",
    smallestSafeScope: "Use short-lived IAM roles (AWS SSO locally, OIDC in CI, instance/task roles in production) or an IAM user restricted to a single resource ARN.",
    fixSteps: [
      "Check which IAM user owns this key in AWS IAM Console -> Users -> Security credentials.",
      "Migrate local dev to `aws sso login` and CI to GitHub Actions OIDC (`aws-actions/configure-aws-credentials`).",
      "If a static key is unavoidable, attach a single least-privilege inline policy scoped to exact bucket/resource ARNs.",
      "Deactivate and delete the old AKIA key after migrating."
    ],
    createKeyUrl: "https://console.aws.amazon.com/iam/home#/roles",
    revokeKeyUrl: "https://console.aws.amazon.com/iam/home#/users",
    docUrl: "https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_identifiers.html",
    lastVerified: LAST_VERIFIED,
    pairGroup: "aws",
    pairRole: "id"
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
    impact: "Temporary AWS STS session credential. Valid until session expiry (typically 1\u201312 hours) with the assumed role's permissions.",
    smallestSafeScope: "Avoid writing temporary STS credentials into .env files; inject them via AWS CLI profiles or role assumption at runtime.",
    fixSteps: [
      "Remove temporary ASIA keys from .env once the session expires.",
      "Use `aws sso login` or `AWS_PROFILE` instead of pasting STS credentials into .env."
    ],
    createKeyUrl: "https://console.aws.amazon.com/iam/home#/roles",
    revokeKeyUrl: "https://console.aws.amazon.com/iam/home#/roles",
    docUrl: "https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_identifiers.html",
    lastVerified: LAST_VERIFIED,
    pairGroup: "aws",
    pairRole: "id"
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
    impact: "Secret half of an AWS IAM key pair. Combined with its access key ID, grants full programmatic access for that IAM principal.",
    smallestSafeScope: "Replace static IAM key pairs with short-lived IAM roles (SSO locally, OIDC in CI, IAM roles in prod).",
    fixSteps: [
      "Locate the paired IAM access key in AWS IAM Console.",
      "Switch to short-lived IAM roles or attach a minimal resource-scoped policy.",
      "Deactivate and delete the static key pair if exposed."
    ],
    createKeyUrl: "https://console.aws.amazon.com/iam/home#/roles",
    revokeKeyUrl: "https://console.aws.amazon.com/iam/home#/users",
    docUrl: "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html",
    lastVerified: LAST_VERIFIED,
    pairGroup: "aws",
    pairRole: "secret"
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
    impact: "Full OpenAI organization administration: create/revoke API keys, manage members and projects, and view billing/audit logs.",
    smallestSafeScope: "Never store an admin key in an application .env. Use a project-scoped restricted key (sk-proj-) with only the model endpoints your app calls.",
    fixSteps: [
      "Create a project-scoped API key with Restricted permissions in OpenAI Platform.",
      "Enable only the specific endpoints needed (e.g., Model capabilities: Write) and set a monthly project spend limit.",
      "Remove sk-admin- from .env and revoke it in Organization -> Admin keys."
    ],
    createKeyUrl: "https://platform.openai.com/api-keys",
    revokeKeyUrl: "https://platform.openai.com/settings/organization/admin-keys",
    docUrl: "https://platform.openai.com/docs/api-reference/authentication",
    lastVerified: LAST_VERIFIED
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
    impact: "Can make billable OpenAI API calls under this project, read/upload project files and assistants, and exhaust your monthly spend cap.",
    smallestSafeScope: "Set key permissions to Restricted (only required endpoints), enable a hard monthly budget limit on the project, and keep server-side only.",
    fixSteps: [
      "Open OpenAI Platform -> API keys and verify this key uses Restricted permissions instead of All.",
      "Set a low monthly budget cap in Project Settings -> Limits.",
      "Revoke and recreate the key if it was exposed."
    ],
    createKeyUrl: "https://platform.openai.com/api-keys",
    revokeKeyUrl: "https://platform.openai.com/api-keys",
    docUrl: "https://platform.openai.com/docs/api-reference/authentication",
    lastVerified: LAST_VERIFIED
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
    impact: "Project service account credential able to call OpenAI APIs, incur billing charges, and access project-level files and batches.",
    smallestSafeScope: "Restrict to a dedicated project with a hard spend limit and only the required model permissions.",
    fixSteps: [
      "Verify the service account belongs to a dedicated project with a monthly spend limit.",
      "Rotate the key in OpenAI Platform -> Project -> Service accounts if leaked."
    ],
    createKeyUrl: "https://platform.openai.com/api-keys",
    revokeKeyUrl: "https://platform.openai.com/api-keys",
    docUrl: "https://platform.openai.com/docs/api-reference/authentication",
    lastVerified: LAST_VERIFIED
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
    impact: "Legacy user-level OpenAI key with broad access across projects and full billing exposure.",
    smallestSafeScope: "Replace with a project-scoped restricted key (sk-proj-) with explicit endpoint limits and a project budget cap.",
    fixSteps: [
      "Create a new project-scoped key (sk-proj-) with Restricted permissions.",
      "Configure a monthly budget limit on that project.",
      "Swap the key in .env and revoke the legacy sk- key."
    ],
    createKeyUrl: "https://platform.openai.com/api-keys",
    revokeKeyUrl: "https://platform.openai.com/api-keys",
    docUrl: "https://platform.openai.com/docs/api-reference/authentication",
    lastVerified: LAST_VERIFIED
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
    impact: "Full Anthropic organization admin access: manage workspaces, create/revoke API keys, invite/remove members, and inspect usage.",
    smallestSafeScope: "Never place an Anthropic admin key in an app .env. Replace with a workspace-scoped API key (sk-ant-api03-) with a spend limit.",
    fixSteps: [
      "Create a workspace-scoped standard API key in Anthropic Console.",
      "Set a monthly spend limit on the workspace.",
      "Remove sk-ant-admin* from .env and revoke it immediately in Console -> Settings -> Admin API keys."
    ],
    createKeyUrl: "https://console.anthropic.com/settings/keys",
    revokeKeyUrl: "https://console.anthropic.com/settings/admin-keys",
    docUrl: "https://docs.anthropic.com/en/api/admin-api/apikeys/get-api-key",
    lastVerified: LAST_VERIFIED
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
    impact: "Can call Claude API endpoints and run up billable token usage up to the workspace spend cap.",
    smallestSafeScope: "Isolate per environment in its own Anthropic workspace with a tight monthly spend cap; keep server-side only.",
    fixSteps: [
      "Create a dedicated workspace (dev/staging/prod) in Anthropic Console with a monthly spend limit.",
      "Generate one key per environment and keep it out of client bundles.",
      "Delete and replace the key if exposed."
    ],
    createKeyUrl: "https://console.anthropic.com/settings/keys",
    revokeKeyUrl: "https://console.anthropic.com/settings/keys",
    docUrl: "https://docs.anthropic.com/en/api/getting-started",
    lastVerified: LAST_VERIFIED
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
    impact: "Elevated server-side Supabase key that bypasses Row Level Security (RLS) and can read, modify, or delete every table and user.",
    smallestSafeScope: "Use only in trusted backend services. For client/browser access, use the publishable/anon key paired with strict Row Level Security policies.",
    fixSteps: [
      "Ensure sb_secret_ is only used in server-side code (API routes, Edge Functions, workers).",
      "In frontend code, switch to the sb_publishable_ (or anon) key and enforce RLS on every table.",
      "Rotate the secret key in Supabase Dashboard -> Project Settings -> API Keys if leaked."
    ],
    createKeyUrl: "https://supabase.com/dashboard/project/_/settings/api-keys",
    revokeKeyUrl: "https://supabase.com/dashboard/project/_/settings/api-keys",
    docUrl: "https://supabase.com/docs/guides/api/api-keys",
    lastVerified: LAST_VERIFIED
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
    impact: "Designed for public client use, provided Row Level Security (RLS) is enabled on all tables.",
    smallestSafeScope: "Safe in public frontend env vars; double-check that RLS is enabled on every Supabase table.",
    fixSteps: [
      "Confirm Row Level Security (RLS) is enabled on all public-schema tables in Supabase."
    ],
    createKeyUrl: "https://supabase.com/dashboard/project/_/settings/api-keys",
    revokeKeyUrl: "https://supabase.com/dashboard/project/_/settings/api-keys",
    docUrl: "https://supabase.com/docs/guides/api/api-keys",
    lastVerified: LAST_VERIFIED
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
    impact: "Firebase Web API keys are intentionally public project identifiers used by client SDKs. Security is enforced by Firebase Security Rules, App Check, and GCP API restrictions rather than keeping this key secret.",
    smallestSafeScope: "Safe in public frontend env vars; restrict this key in Google Cloud Console to Firebase APIs + your production HTTP referrers and enforce Firestore/Storage Security Rules.",
    fixSteps: [
      "Verify Firestore, Realtime Database, and Storage Security Rules deny unauthorized reads/writes.",
      "Restrict this key in Google Cloud Console -> APIs & Services -> Credentials to only Firebase APIs and your production domains.",
      "Enable Firebase App Check to reduce abuse from non-app clients."
    ],
    createKeyUrl: "https://console.firebase.google.com/",
    revokeKeyUrl: "https://console.cloud.google.com/apis/credentials",
    docUrl: "https://firebase.google.com/docs/projects/api-keys",
    lastVerified: LAST_VERIFIED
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
    impact: "Google Cloud / Maps / Gemini / Firebase API key. If unrestricted, anyone can call enabled Google APIs (e.g. Maps, Gemini, Places) and bill your GCP project.",
    smallestSafeScope: "Restrict the key in Google Cloud Console to specific APIs AND either HTTP referrers (for browser keys) or server IP addresses (for backend keys).",
    fixSteps: [
      "Open Google Cloud Console -> APIs & Services -> Credentials and select this key.",
      "Under API restrictions, allow only the exact APIs your app uses.",
      "Under Application restrictions, lock to your production HTTP referrers or server IPs.",
      "Rotate the key if it is a server-side Gemini/Cloud key that was exposed publicly."
    ],
    createKeyUrl: "https://console.cloud.google.com/apis/credentials",
    revokeKeyUrl: "https://console.cloud.google.com/apis/credentials",
    docUrl: "https://cloud.google.com/docs/authentication/api-keys",
    lastVerified: LAST_VERIFIED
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
    impact: "Authenticates as the bound Google Cloud service account on supported APIs, such as Gemini. Use can consume project quota and incur charges; access depends on API restrictions and the account's IAM permissions.",
    smallestSafeScope: "Restrict the key to the one API your app calls, such as the Gemini API. Bind it to a dedicated service account with only the IAM permissions needed; prefer short-lived credentials for supported production workloads.",
    fixSteps: [
      "Inspect the key's API restrictions and the bound service account's IAM roles in Google Cloud Console.",
      "Create a restricted replacement on a dedicated least-privilege service account and store it on the server.",
      "Deploy the replacement and delete the old key."
    ],
    createKeyUrl: "https://console.cloud.google.com/apis/credentials",
    revokeKeyUrl: "https://console.cloud.google.com/apis/credentials",
    docUrl: "https://cloud.google.com/docs/authentication/api-keys",
    lastVerified: LAST_VERIFIED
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
    impact: "Acts as an individual Slack user: can read private channels and DMs, post messages as that person, and access files based on user scopes.",
    smallestSafeScope: "Replace with a bot token (xoxb-) limited to specific channels and minimal scopes (e.g. chat:write only), or an incoming webhook for one-way posts.",
    fixSteps: [
      "Open api.slack.com/apps -> OAuth & Permissions and remove unnecessary User Token Scopes.",
      "Switch to a Bot Token (xoxb-) with only the required bot scopes (e.g., chat:write).",
      "Revoke the xoxp- token immediately if it was exposed."
    ],
    createKeyUrl: "https://api.slack.com/apps",
    revokeKeyUrl: "https://api.slack.com/apps",
    docUrl: "https://api.slack.com/authentication/token-types",
    lastVerified: LAST_VERIFIED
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
    impact: "Acts as the Slack bot in channels it has been invited to; exact scopes (read history, post, manage channels) are not readable offline.",
    smallestSafeScope: "Audit bot scopes in api.slack.com/apps and keep only what the bot needs (e.g. chat:write). For simple alerts, use a single-channel Incoming Webhook.",
    fixSteps: [
      "Review Bot Token Scopes in api.slack.com/apps -> OAuth & Permissions.",
      "Invite the bot only to the specific channels it needs.",
      "Rotate the token in api.slack.com/apps if exposed."
    ],
    createKeyUrl: "https://api.slack.com/apps",
    revokeKeyUrl: "https://api.slack.com/apps",
    docUrl: "https://api.slack.com/authentication/token-types",
    lastVerified: LAST_VERIFIED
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
    impact: "App-level Slack token (often used for Socket Mode connections or app configuration APIs across workspaces).",
    smallestSafeScope: "Restrict to only connections:write if used for Socket Mode, and rotate immediately if exposed.",
    fixSteps: [
      "Open api.slack.com/apps -> Basic Information -> App-Level Tokens.",
      "Verify only the required scope (such as connections:write) is granted.",
      "Revoke and regenerate the token if leaked."
    ],
    createKeyUrl: "https://api.slack.com/apps",
    revokeKeyUrl: "https://api.slack.com/apps",
    docUrl: "https://api.slack.com/authentication/token-types#app",
    lastVerified: LAST_VERIFIED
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
    impact: "Twilio account identifier. Harmless alone, but paired with an Auth Token or API Key Secret it grants programmatic access to SMS, voice, and billing.",
    smallestSafeScope: "Use a Restricted API Key (SK...) instead of the master Auth Token when authenticating with this Account SID.",
    fixSteps: [
      "Pair this Account SID with a scoped Twilio API Key (SK...) rather than the master Auth Token."
    ],
    createKeyUrl: "https://console.twilio.com/us1/account/keys-credentials/api-keys",
    revokeKeyUrl: "https://console.twilio.com/us1/account/keys-credentials/api-keys",
    docUrl: "https://www.twilio.com/docs/iam/api-keys",
    lastVerified: LAST_VERIFIED,
    pairGroup: "twilio",
    pairRole: "id"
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
    impact: "Twilio API Key identifier. When paired with its secret, can call Twilio APIs according to the key's Standard/Restricted permissions.",
    smallestSafeScope: "Use a Restricted API Key scoped only to the Twilio product needed (e.g., Programmable Messaging: create) rather than a Standard or Main key.",
    fixSteps: [
      "Check whether this key is Restricted or Standard in Twilio Console -> Account -> API keys & tokens.",
      "Delete and replace the key if its paired secret was leaked."
    ],
    createKeyUrl: "https://console.twilio.com/us1/account/keys-credentials/api-keys",
    revokeKeyUrl: "https://console.twilio.com/us1/account/keys-credentials/api-keys",
    docUrl: "https://www.twilio.com/docs/iam/api-keys/restricted-api-keys",
    lastVerified: LAST_VERIFIED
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
    impact: "Master Twilio account credential: can send SMS/calls worldwide (SMS pumping fraud), read message logs, and modify subaccounts/billing.",
    smallestSafeScope: "Replace the master Auth Token with a Twilio Restricted API Key scoped strictly to the endpoints your app calls.",
    fixSteps: [
      "Open Twilio Console -> Account -> API keys & tokens -> Create API key -> Restricted.",
      "Grant only the exact permissions needed (e.g., Messages: Create).",
      "Update your app to authenticate with the API Key SID + Secret, and rotate the secondary/primary Auth Token if exposed."
    ],
    createKeyUrl: "https://console.twilio.com/us1/account/keys-credentials/api-keys",
    revokeKeyUrl: "https://console.twilio.com/us1/account/keys-credentials/api-keys",
    docUrl: "https://www.twilio.com/docs/iam/api-keys/restricted-api-keys",
    lastVerified: LAST_VERIFIED,
    pairGroup: "twilio",
    pairRole: "secret"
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
    impact: "Can send email as your verified domain (phishing/spam risk, domain reputation damage) and, if Full Access, read contacts and manage account settings.",
    smallestSafeScope: "Create a Restricted Access SendGrid API key with only Mail Send -> Mail Send enabled (all other permissions Off).",
    fixSteps: [
      "Open SendGrid -> Settings -> API Keys -> Create API Key -> Restricted Access.",
      "Enable only 'Mail Send' (leave Billing, API Keys, Marketing, and Settings off).",
      "Replace the key in .env and delete the old key in SendGrid."
    ],
    createKeyUrl: "https://app.sendgrid.com/settings/api_keys",
    revokeKeyUrl: "https://app.sendgrid.com/settings/api_keys",
    docUrl: "https://www.twilio.com/docs/sendgrid/ui/account-and-settings/api-keys",
    lastVerified: LAST_VERIFIED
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
    impact: "Can send email from an authorized domain, risking abuse and damage to sender reputation. Full-access keys can also manage resources such as domains and API keys.",
    smallestSafeScope: "Use a Sending access key restricted to the single verified domain your app sends from, rather than a Full access key.",
    fixSteps: [
      "Create a Sending access key in Resend and select the sending domain.",
      "Deploy it to the server and delete the old key."
    ],
    createKeyUrl: "https://resend.com/api-keys",
    revokeKeyUrl: "https://resend.com/api-keys",
    docUrl: "https://resend.com/docs/dashboard/api-keys/introduction",
    lastVerified: LAST_VERIFIED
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
    impact: "Can read data from the associated Redis database. A Standard token can also modify or delete data and run administrative commands.",
    smallestSafeScope: "Use a Read Only token for read-only workloads; confirm its access in the Upstash Console rather than relying on the variable name. For narrower access or writes, issue a Redis ACL REST token limited to the commands and keys your service needs.",
    fixSteps: [
      "Check the Redis database's REST token type in the Upstash Console.",
      "Deploy a scoped replacement and rotate the exposed credential."
    ],
    createKeyUrl: "https://console.upstash.com/redis",
    revokeKeyUrl: "https://console.upstash.com/redis",
    docUrl: "https://upstash.com/docs/redis/features/restapi",
    lastVerified: LAST_VERIFIED
  },
  {
    id: "upstash-qstash-token",
    provider: "Upstash",
    keyType: "QStash API token",
    pattern: /^[A-Za-z0-9+/_-]{24,256}={0,2}$/,
    validator: (value, key) => !isPlaceholder(value) && (/^eyJVc2VySUQiOi[A-Za-z0-9+/]{66,242}={0,2}$/.test(value) || /(?:^|_)(?:UPSTASH_)?QSTASH_(?:REST_)?(?:READ_?ONLY_)?TOKEN$/i.test(key)),
    severity: "high",
    confidence: "likely",
    secretClass: "secret",
    scopeReadableOffline: false,
    impact: "May expose QStash messages or logs. A write-capable token can publish messages, change schedules, or consume your quota.",
    smallestSafeScope: "Use a QStash Read-only token for monitoring. Keep publishing tokens on the backend and isolate workloads that should not share message or schedule access.",
    fixSteps: [
      "Check the token type in the QStash console and choose Read-only if publishing is not required.",
      "Rotate the exposed token and update the services that use it."
    ],
    createKeyUrl: "https://console.upstash.com/qstash",
    revokeKeyUrl: "https://console.upstash.com/qstash",
    docUrl: "https://upstash.com/docs/qstash/howto/readonly-token",
    lastVerified: LAST_VERIFIED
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
    impact: "Can query data and metadata in the associated Vector index. A write-capable token can alter or delete indexed data.",
    smallestSafeScope: "Use the index's Read Only token for query and fetch workloads. Keep write tokens server-side and use separate indexes for workloads that need independent access.",
    fixSteps: [
      "Inspect the index's credentials in the Upstash Console and use Read Only unless writes are required.",
      "Deploy the replacement and rotate the exposed token."
    ],
    createKeyUrl: "https://console.upstash.com/vector",
    revokeKeyUrl: "https://console.upstash.com/vector",
    docUrl: "https://upstash.com/docs/vector/api/endpoints/query",
    lastVerified: LAST_VERIFIED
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
    impact: "Can read X API data available to the app and consume its quota or paid usage. An app-only bearer token cannot post on behalf of a user.",
    smallestSafeScope: "Use a dedicated app with app-only access for public-data reads. Do not substitute a user token with write scopes for a read-only integration.",
    fixSteps: [
      "Regenerate the bearer token under Keys and Tokens in the X Developer Console.",
      "Keep the replacement server-side and check app usage for unexpected requests."
    ],
    createKeyUrl: "https://console.x.com/",
    revokeKeyUrl: "https://console.x.com/",
    docUrl: "https://docs.x.com/fundamentals/authentication/oauth-2-0/application-only",
    lastVerified: LAST_VERIFIED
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
    impact: "Identifies an X app. The key alone cannot act on behalf of a user; it is used with the API key secret and, for user-context requests, user credentials.",
    smallestSafeScope: "Prefer OAuth 2.0 app-only authentication for public reads or user authorization with only the scopes needed. While using OAuth 1.0a, keep the app Read only unless it needs to write.",
    fixSteps: [
      "Check app permissions in the X Developer Console.",
      "Regenerate the key pair if the paired secret was exposed."
    ],
    createKeyUrl: "https://console.x.com/",
    revokeKeyUrl: "https://console.x.com/",
    docUrl: "https://docs.x.com/fundamentals/authentication/oauth-1-0a/api-key-and-secret",
    lastVerified: LAST_VERIFIED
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
    impact: "With the matching API key, can authenticate as the app and obtain app-only access. Acting for a user also requires that user's credentials.",
    smallestSafeScope: "Use a dedicated app-only bearer token for public-data reads. For user actions, prefer OAuth 2.0 with PKCE and request only the required user scopes.",
    fixSteps: [
      "Regenerate the API key and secret in the X Developer Console.",
      "Update the backend and review app access and usage."
    ],
    createKeyUrl: "https://console.x.com/",
    revokeKeyUrl: "https://console.x.com/",
    docUrl: "https://docs.x.com/fundamentals/authentication/oauth-1-0a/api-key-and-secret",
    lastVerified: LAST_VERIFIED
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
    impact: "Can authorize calls in a user's context, including posting or other writes if permitted. OAuth 1.0a requires the matching token, token secret, and app credentials.",
    smallestSafeScope: "Use OAuth 2.0 with PKCE and request only the required scopes (e.g., tweet.read and users.read for reads). Omit write scopes and offline.access unless required.",
    fixSteps: [
      "Revoke the exposed user credential and reauthorize the app with narrower permissions.",
      "Use app-only access instead if the workload does not need user context."
    ],
    createKeyUrl: "https://console.x.com/",
    revokeKeyUrl: "https://console.x.com/",
    docUrl: "https://docs.x.com/fundamentals/authentication/oauth-2-0/authorization-code",
    lastVerified: LAST_VERIFIED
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
    impact: "Identifies the merchant for Checkout. The key ID alone does not authenticate Razorpay API requests.",
    smallestSafeScope: "Expose only the key ID in Checkout and keep the matching secret on the server.",
    fixSteps: [
      "Confirm the frontend uses the key ID, not the key secret."
    ],
    createKeyUrl: "https://dashboard.razorpay.com/",
    revokeKeyUrl: "https://dashboard.razorpay.com/",
    docUrl: "https://razorpay.com/docs/payments/payment-gateway/web-integration/standard/",
    lastVerified: LAST_VERIFIED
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
    impact: "With the matching key ID, can call payment APIs available to the account, including captures and refunds in live mode.",
    smallestSafeScope: "Use test keys outside production. Keep live credentials in a dedicated backend that exposes only the payment operations the integration needs.",
    fixSteps: [
      "Check the paired key ID to identify the mode.",
      "Generate a new key pair, deploy it to the backend, and deactivate the old pair."
    ],
    createKeyUrl: "https://dashboard.razorpay.com/",
    revokeKeyUrl: "https://dashboard.razorpay.com/",
    docUrl: "https://razorpay.com/docs/api/authentication/",
    lastVerified: LAST_VERIFIED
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
    impact: "A bearer can call PayPal REST APIs until expiration. Depending on the app's grants, it may access order data, capture payments, or issue refunds.",
    smallestSafeScope: "Use a dedicated REST app with only required features, keep sandbox and live apps separate, and obtain short-lived access tokens on demand.",
    fixSteps: [
      "Review the REST app's enabled features and recent API usage.",
      "If the client secret was also exposed, rotate it and issue fresh access tokens."
    ],
    createKeyUrl: "https://developer.paypal.com/dashboard/applications",
    revokeKeyUrl: "https://developer.paypal.com/dashboard/applications",
    docUrl: "https://developer.paypal.com/api/rest/authentication/",
    lastVerified: LAST_VERIFIED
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
    impact: "Can access live billing data or modify transactions and subscriptions according to the key's permissions.",
    smallestSafeScope: "Grant only the API permissions this backend calls, set an expiration, and use a separate key for each integration.",
    fixSteps: [
      "Create a replacement in the matching environment with only required permissions.",
      "Deploy it on the server and revoke the exposed key."
    ],
    createKeyUrl: "https://vendors.paddle.com/",
    revokeKeyUrl: "https://vendors.paddle.com/",
    docUrl: "https://developer.paddle.com/api-reference/about/authentication/",
    lastVerified: LAST_VERIFIED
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
    impact: "Can access or modify sandbox billing data according to its permissions; it does not authorize live payments.",
    smallestSafeScope: "Grant only the API permissions this backend calls, set an expiration, and use a separate key for each integration.",
    fixSteps: [
      "Create a replacement in the matching environment with only required permissions.",
      "Deploy it on the server and revoke the exposed key."
    ],
    createKeyUrl: "https://sandbox-vendors.paddle.com/",
    revokeKeyUrl: "https://sandbox-vendors.paddle.com/",
    docUrl: "https://developer.paddle.com/api-reference/about/authentication/",
    lastVerified: LAST_VERIFIED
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
    impact: "Designed for Paddle.js checkout and price previews. It does not grant server-side API access.",
    smallestSafeScope: "Use only the client-side token in Paddle.js and keep API keys on the backend.",
    fixSteps: [
      "Check that the client token is for the intended live or sandbox environment."
    ],
    createKeyUrl: "https://vendors.paddle.com/",
    revokeKeyUrl: "https://vendors.paddle.com/",
    docUrl: "https://developer.paddle.com/paddle-js/about/client-side-tokens/",
    lastVerified: LAST_VERIFIED
  },
  {
    id: "lemonsqueezy-api-key",
    provider: "Lemon Squeezy",
    keyType: "API key (RS256 JWT)",
    pattern: /^eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{100,}$/,
    keyNamePattern: /(?:^|_)LEMON_?SQUEEZY_API_KEY$/i,
    validator: (value) => {
      const jwt = decodeJwt(value);
      return jwt?.alg === "RS256" && typeof jwt.aud === "string" && jwt.exp !== void 0;
    },
    severity: "high",
    confidence: "likely",
    secretClass: "secret",
    scopeReadableOffline: false,
    impact: "Can access store or customer data and invoke billing operations available to the issuing account and mode.",
    smallestSafeScope: "Use a dedicated key per backend integration and test-mode keys outside production. Limit callers to the specific operations exposed by your backend.",
    fixSteps: [
      "Check the key's mode in the Lemon Squeezy dashboard.",
      "Issue a replacement in that mode and revoke the exposed key."
    ],
    createKeyUrl: "https://app.lemonsqueezy.com/settings/api",
    revokeKeyUrl: "https://app.lemonsqueezy.com/settings/api",
    docUrl: "https://docs.lemonsqueezy.com/api/getting-started/requests",
    lastVerified: LAST_VERIFIED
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
    impact: "Grants access to Cloudflare APIs with the user's privileges when used with the account email, including account and zone changes.",
    smallestSafeScope: "Replace the Global API Key with an API token limited to the required actions and account or zone.",
    fixSteps: [
      "Migrate integrations to scoped tokens and rotate the Global API Key in the Cloudflare dashboard."
    ],
    createKeyUrl: "https://dash.cloudflare.com/",
    revokeKeyUrl: "https://dash.cloudflare.com/",
    docUrl: "https://developers.cloudflare.com/fundamentals/api/get-started/token-formats/",
    lastVerified: LAST_VERIFIED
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
    impact: "Can act on Cloudflare accounts, zones, or services granted to the token. Write permissions may authorize DNS or deployment changes.",
    smallestSafeScope: "Grant only the required permissions on the intended account or zone (for example, DNS Edit on one zone). Limit client IPs and validity where practical.",
    fixSteps: [
      "Create a scoped replacement in the Cloudflare dashboard and revoke the exposed token."
    ],
    createKeyUrl: "https://dash.cloudflare.com/",
    revokeKeyUrl: "https://dash.cloudflare.com/",
    docUrl: "https://developers.cloudflare.com/fundamentals/api/get-started/create-token/",
    lastVerified: LAST_VERIFIED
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
    impact: "Can access Sentry projects and organizations available to the user, subject to the token's permissions.",
    smallestSafeScope: "For CI releases use a dedicated organization token. For user tools grant only the required read or write scopes.",
    fixSteps: [
      "Create a narrower replacement and revoke the exposed personal token in Sentry settings."
    ],
    createKeyUrl: "https://sentry.io/settings/",
    revokeKeyUrl: "https://sentry.io/settings/",
    docUrl: "https://docs.sentry.io/account/auth-tokens/",
    lastVerified: LAST_VERIFIED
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
    impact: "Can access organization resources or perform automation such as managing releases, subject to the token's permissions.",
    smallestSafeScope: "Use a dedicated token for each workload and target organization. Grant only required permissions, such as the release permissions needed to upload artifacts.",
    fixSteps: [
      "Replace the token in CI or the service configuration and revoke the exposed token."
    ],
    createKeyUrl: "https://sentry.io/settings/",
    revokeKeyUrl: "https://sentry.io/settings/",
    docUrl: "https://docs.sentry.io/account/auth-tokens/",
    lastVerified: LAST_VERIFIED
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
    impact: "Can read private project data and change project resources if allowed by the key's scopes.",
    smallestSafeScope: "Limit project access and grant only the resource scopes this workload needs. Use OAuth for apps installed by other users.",
    fixSteps: [
      "Create a narrowly scoped replacement, deploy it server-side, and revoke the exposed key."
    ],
    createKeyUrl: "https://app.posthog.com/settings/user-api-keys",
    revokeKeyUrl: "https://app.posthog.com/settings/user-api-keys",
    docUrl: "https://posthog.com/docs/api/personal-api-keys",
    lastVerified: LAST_VERIFIED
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
    impact: "Designed for client-side event ingestion and feature flags, not private API access. A public token can still receive unwanted events.",
    smallestSafeScope: "Use the project token in client SDKs; put personal API keys only on the server and use separate test and production projects.",
    fixSteps: [
      "Confirm the client configuration contains only a project token."
    ],
    createKeyUrl: "https://app.posthog.com/",
    revokeKeyUrl: "https://app.posthog.com/",
    docUrl: "https://posthog.com/docs/api",
    lastVerified: LAST_VERIFIED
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
    impact: "Can read or modify Linear workspace data within the key's permissible teams and operations.",
    smallestSafeScope: "Limit the key to the required teams and permissions. Use read access for reporting or a specific issue/comment permission instead of full access.",
    fixSteps: [
      "Create a replacement in Security & Access, migrate the integration, and revoke the old key."
    ],
    createKeyUrl: "https://linear.app/settings/account/security",
    revokeKeyUrl: "https://linear.app/settings/account/security",
    docUrl: "https://linear.app/docs/api-and-webhooks",
    lastVerified: LAST_VERIFIED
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
    impact: "Can read workspace data or act through the authorized app according to the approved scopes.",
    smallestSafeScope: "Request only the required OAuth scopes, such as read for reporting or issues:create for issue intake.",
    fixSteps: [
      "Revoke the app authorization or exposed token and reauthorize it with reduced scopes."
    ],
    createKeyUrl: "https://linear.app/settings/account/security",
    revokeKeyUrl: "https://linear.app/settings/account/security",
    docUrl: "https://linear.app/developers/oauth-2-0-authentication",
    lastVerified: LAST_VERIFIED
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
    impact: "Raw asymmetric private key: can forge signatures/JWTs, impersonate servers or GitHub Apps, or decrypt TLS/SSH traffic.",
    smallestSafeScope: "Store private keys in a dedicated secret manager or KMS (AWS KMS, GCP KMS, Vault) instead of a local .env file, and rotate immediately if exposed.",
    fixSteps: [
      "Generate a new key pair and revoke/remove the compromised public key from all relying services.",
      "Load private keys at runtime from a secret manager or KMS rather than committing or copying them in .env."
    ],
    createKeyUrl: "https://docs.github.com/en/authentication/connecting-to-github-with-ssh",
    revokeKeyUrl: "https://docs.github.com/en/authentication/connecting-to-github-with-ssh",
    docUrl: "https://datatracker.ietf.org/doc/html/rfc7468",
    lastVerified: LAST_VERIFIED
  }
];

// packages/core/dist/analyzers/connectionString.js
var SUPPORTED_PROTOCOLS = /* @__PURE__ */ new Set([
  "postgres",
  "postgresql",
  "mysql",
  "mariadb",
  "mongodb",
  "mongodb+srv",
  "redis",
  "rediss",
  "amqp",
  "amqps",
  "mssql"
]);
var SUPERUSER_NAMES = /* @__PURE__ */ new Set([
  "postgres",
  "root",
  "admin",
  "administrator",
  "sa",
  "superuser",
  "master",
  "default"
]);
var LOCAL_HOSTS = /* @__PURE__ */ new Set(["localhost", "127.0.0.1", "::1", "0.0.0.0", "host.docker.internal"]);
var PASSWORD_QUERY_KEYS = /* @__PURE__ */ new Set(["password", "sslpassword", "pwd"]);
var PROTOCOL_DISPLAY = {
  postgres: "PostgreSQL",
  postgresql: "PostgreSQL",
  mysql: "MySQL",
  mariadb: "MariaDB",
  mongodb: "MongoDB",
  "mongodb+srv": "MongoDB",
  redis: "Redis",
  rediss: "Redis",
  amqp: "RabbitMQ / AMQP",
  amqps: "RabbitMQ / AMQP",
  mssql: "SQL Server"
};
function safeDecodeURIComponent(value) {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}
function stripIpv6Brackets(host) {
  return host.startsWith("[") && host.endsWith("]") ? host.slice(1, -1) : host;
}
function parseHostEntry(rawHost) {
  if (rawHost.startsWith("[")) {
    const closeIdx = rawHost.indexOf("]");
    if (closeIdx !== -1) {
      const host = rawHost.slice(1, closeIdx);
      const rest = rawHost.slice(closeIdx + 1);
      const port = rest.startsWith(":") ? rest.slice(1) || void 0 : void 0;
      return { host, port };
    }
  }
  const colonIdx = rawHost.lastIndexOf(":");
  if (colonIdx !== -1 && rawHost.indexOf(":") === colonIdx) {
    return {
      host: rawHost.slice(0, colonIdx),
      port: rawHost.slice(colonIdx + 1) || void 0
    };
  }
  return { host: rawHost };
}
function isLocalHostSpec(hostSpec) {
  const parts = hostSpec.split(",").map((p) => p.trim()).filter(Boolean);
  if (parts.length === 0)
    return false;
  return parts.every((part) => {
    const { host } = parseHostEntry(part);
    return LOCAL_HOSTS.has(stripIpv6Brackets(host).toLowerCase());
  });
}
function parseConnectionString(value) {
  const trimmed = value.trim();
  const protoMatch = trimmed.match(/^([a-zA-Z][a-zA-Z0-9+.-]*):\/\//);
  if (!protoMatch?.[1]) {
    return null;
  }
  const protocol = protoMatch[1].toLowerCase();
  if (!SUPPORTED_PROTOCOLS.has(protocol)) {
    return null;
  }
  const remainder = trimmed.slice(protoMatch[0].length);
  if (remainder.length === 0) {
    return null;
  }
  const hashIdx = remainder.indexOf("#");
  const withoutHash = hashIdx === -1 ? remainder : remainder.slice(0, hashIdx);
  const queryIdx = withoutHash.indexOf("?");
  const queryStr = queryIdx === -1 ? "" : withoutHash.slice(queryIdx + 1);
  const beforeQuery = queryIdx === -1 ? withoutHash : withoutHash.slice(0, queryIdx);
  const slashIdx = beforeQuery.indexOf("/");
  const authority = slashIdx === -1 ? beforeQuery : beforeQuery.slice(0, slashIdx);
  const database = slashIdx === -1 ? void 0 : beforeQuery.slice(slashIdx + 1).replace(/^\/+/, "") || void 0;
  let username;
  let hasUserinfoPassword = false;
  let hostPart = authority;
  const atIdx = authority.lastIndexOf("@");
  if (atIdx !== -1) {
    const userinfo = authority.slice(0, atIdx);
    hostPart = authority.slice(atIdx + 1);
    const colonIdx = userinfo.indexOf(":");
    if (colonIdx !== -1) {
      const rawUser = userinfo.slice(0, colonIdx);
      const rawPass = userinfo.slice(colonIdx + 1);
      username = rawUser ? safeDecodeURIComponent(rawUser) : void 0;
      hasUserinfoPassword = rawPass.length > 0;
    } else if (userinfo.length > 0) {
      username = safeDecodeURIComponent(userinfo);
    }
  }
  let hasQueryPassword = false;
  if (queryStr.length > 0) {
    const params = new URLSearchParams(queryStr);
    for (const [k, v] of params.entries()) {
      const lower = k.toLowerCase();
      if (PASSWORD_QUERY_KEYS.has(lower) && v.length > 0) {
        hasQueryPassword = true;
      }
      if (!username && (lower === "user" || lower === "username") && v.length > 0) {
        username = v;
      }
    }
  }
  if (hostPart.length === 0) {
    return null;
  }
  const hostEntries = hostPart.split(",").map((h) => h.trim()).filter(Boolean);
  const firstParsed = hostEntries[0] ? parseHostEntry(hostEntries[0]) : void 0;
  const host = hostEntries.length > 1 ? hostPart : firstParsed?.host ? stripIpv6Brackets(firstParsed.host) : void 0;
  const port = hostEntries.length === 1 ? firstParsed?.port : void 0;
  const hasPassword = hasUserinfoPassword || hasQueryPassword;
  const isSuperuser = username !== void 0 && SUPERUSER_NAMES.has(username.toLowerCase());
  return {
    protocol,
    host,
    port,
    username,
    database,
    hasPassword,
    isSuperuser
  };
}
function analyzeConnectionString(entry, file) {
  const meta = parseConnectionString(entry.value);
  if (!meta || !meta.hasPassword) {
    return null;
  }
  const provider = PROTOCOL_DISPLAY[meta.protocol] ?? "Database";
  const isLocal = meta.host !== void 0 && isLocalHostSpec(meta.host);
  const notes = [];
  let severity;
  if (isLocal) {
    severity = "low";
    notes.push(`Host "${meta.host}" appears to be local development.`);
  } else if (meta.isSuperuser) {
    severity = "critical";
    notes.push(`Uses privileged/default superuser account "${meta.username}".`);
  } else {
    severity = "high";
  }
  const impact = meta.isSuperuser ? `Direct ${provider} connection with superuser credentials ("${meta.username}"). An attacker can read/drop all tables, alter roles, and exfiltrate the entire database.` : `Direct ${provider} connection string with embedded password${meta.host ? ` for ${meta.host}` : ""}. Grants direct read/write access to the database or cache.`;
  const smallestSafeScope = meta.isSuperuser ? `Create a dedicated application role (not "${meta.username}") with only SELECT/INSERT/UPDATE/DELETE on the single application database, and restrict network access by IP/VPC.` : `Use a least-privilege application user limited to one database/schema, require TLS, and restrict network access to your app's VPC or IP allowlist.`;
  return {
    id: `connection-string-${meta.protocol.replace("+", "-")}`,
    variable: entry.key,
    variables: [entry.key],
    file,
    line: entry.line,
    redactedValue: redactSecret(entry.value),
    provider,
    keyType: meta.isSuperuser ? "Superuser connection string" : "Connection string with password",
    severity,
    baseSeverity: severity,
    confidence: "certain",
    secretClass: "secret",
    publicExposure: false,
    impact,
    smallestSafeScope,
    fixSteps: [
      `Create a dedicated least-privilege ${provider} user for this application (avoid "${meta.username ?? "admin"}").`,
      "Restrict database network access to private VPC/allowlisted IPs and enforce TLS (sslmode=require).",
      "Rotate the database password immediately if this .env was shared or committed."
    ],
    notes: notes.length > 0 ? notes : void 0,
    connectionString: meta
  };
}

// packages/core/dist/analyzers/publicPrefix.js
var PUBLIC_PREFIXES = [
  "NEXT_PUBLIC_",
  "VITE_",
  "REACT_APP_",
  "EXPO_PUBLIC_",
  "NUXT_PUBLIC_",
  "ASTRO_PUBLIC_",
  "SVELTE_APP_",
  "PUBLIC_",
  "GATSBY_",
  "STORYBOOK_",
  "SNOWPACK_PUBLIC_",
  "PARCEL_PUBLIC_"
];
function getPublicPrefix(variableName) {
  for (const prefix2 of PUBLIC_PREFIXES) {
    if (variableName.startsWith(prefix2)) {
      return prefix2;
    }
  }
  return void 0;
}
function applyPublicPrefixCheck(finding, checkedVariables = finding.variables) {
  const matchedPrefix = checkedVariables.map((v) => getPublicPrefix(v)).find((p) => p !== void 0);
  if (!matchedPrefix) {
    return finding;
  }
  if (finding.secretClass === "publishable") {
    const notes = [...finding.notes ?? []];
    notes.push(`Publishable key under ${matchedPrefix}* \u2014 designed for browser/client use, no exposure risk.`);
    return {
      ...finding,
      publicExposure: false,
      publicPrefix: matchedPrefix,
      notes
    };
  }
  if (finding.secretClass === "secret") {
    return {
      ...finding,
      severity: "critical",
      publicExposure: true,
      publicPrefix: matchedPrefix,
      impact: `EXPOSED TO BROWSER (${matchedPrefix}*): bundled into client-side code where anyone can copy it from DevTools. ${finding.impact}`,
      fixSteps: [
        `Remove the ${matchedPrefix} prefix immediately and move all calls using this secret to a server-side endpoint.`,
        "Rotate/revoke the exposed key right away if the app has ever been built or deployed.",
        ...finding.fixSteps
      ]
    };
  }
  return finding;
}

// packages/core/dist/scanner.js
import { createHash } from "node:crypto";

// packages/core/dist/types.js
var SEVERITY_ORDER = [
  "info",
  "low",
  "medium",
  "high",
  "critical"
];
var SEVERITY_RANK = {
  info: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4
};

// packages/core/dist/scanner.js
var CORE_VERSION = "0.1.0";
var UPSTASH_REST_URLS = /* @__PURE__ */ new Map([
  ["upstash-redis-rest-token", /^https:\/\/(?!qstash[.-])[a-z0-9-]+(?<!-vector)(?:\.redis)?\.upstash\.io\/?$/i],
  ["upstash-qstash-token", /^https:\/\/qstash(?:-[a-z0-9-]+)?\.upstash\.io\/?$/i],
  ["upstash-vector-rest-token", /^https:\/\/[a-z0-9-]+(?:-vector|\.vector)\.upstash\.io\/?$/i]
]);
function matchProviderRule(entry) {
  const trimmed = entry.value.trim();
  if (trimmed.length === 0)
    return null;
  for (const rule of PROVIDER_RULES) {
    if (rule.keyNamePattern && !rule.keyNamePattern.test(entry.key)) {
      continue;
    }
    if (!rule.pattern.test(trimmed)) {
      continue;
    }
    if (rule.validator && !rule.validator(trimmed, entry.key)) {
      continue;
    }
    return rule;
  }
  return null;
}
function findUpstashRestUrl(rule, token, entries) {
  const urlPattern = UPSTASH_REST_URLS.get(rule.id);
  if (!urlPattern)
    return void 0;
  const urlKey = token.key.replace(/_(?:READ_?ONLY_)?TOKEN$/i, "_URL");
  if (urlKey === token.key)
    return void 0;
  const candidates = entries.filter((entry) => entry.key === urlKey);
  const url = candidates.length === 1 ? candidates[0] : void 0;
  return url && urlPattern.test(url.value.trim()) ? url : void 0;
}
function findingFromRule(rule, entry, nowMs, file, restUrl) {
  const notes = [];
  if (!rule.scopeReadableOffline) {
    notes.push("Exact scopes cannot be read offline; verify permissions in the provider dashboard.");
  }
  if (restUrl) {
    notes.push(`Paired with Upstash REST URL on line ${restUrl.line}.`);
  }
  const expired = rule.id === "lemonsqueezy-api-key" && decodeJwt(entry.value, nowMs)?.isExpired;
  const severity = expired ? "low" : rule.severity;
  if (expired) {
    notes.push("JWT appears expired based on its exp claim.");
  }
  return {
    id: rule.id,
    variable: restUrl ? `${restUrl.key} + ${entry.key}` : entry.key,
    variables: restUrl ? [restUrl.key, entry.key] : [entry.key],
    file,
    line: entry.line,
    redactedValue: redactSecret(entry.value),
    provider: rule.provider,
    keyType: rule.keyType,
    severity,
    baseSeverity: severity,
    confidence: rule.confidence,
    secretClass: rule.secretClass,
    publicExposure: false,
    impact: expired ? "The JWT expiration has passed; this key should no longer authorize requests." : rule.impact,
    smallestSafeScope: rule.smallestSafeScope,
    fixSteps: [...rule.fixSteps],
    createKeyUrl: rule.createKeyUrl,
    revokeKeyUrl: rule.revokeKeyUrl,
    docUrl: rule.docUrl,
    lastVerified: rule.lastVerified,
    notes: notes.length > 0 ? notes : void 0
  };
}
function hashValue(value) {
  return createHash("sha256").update(value, "utf16le").digest("hex");
}
function mergePairedFindings(items) {
  const consumed = /* @__PURE__ */ new Set();
  const merged = [];
  for (let i = 0; i < items.length; i++) {
    if (consumed.has(i))
      continue;
    const current = items[i];
    if (current.pairGroup && current.pairRole) {
      const wantedRole = current.pairRole === "id" ? "secret" : "id";
      const partnerIdx = items.findIndex((other, idx) => idx !== i && !consumed.has(idx) && other.pairGroup === current.pairGroup && other.pairRole === wantedRole && other.finding.file === current.finding.file);
      if (partnerIdx !== -1) {
        consumed.add(i);
        consumed.add(partnerIdx);
        const partner = items[partnerIdx];
        const idItem = current.pairRole === "id" ? current : partner;
        const secretItem = current.pairRole === "secret" ? current : partner;
        const higherSeverity = SEVERITY_RANK[idItem.finding.severity] >= SEVERITY_RANK[secretItem.finding.severity] ? idItem.finding.severity : secretItem.finding.severity;
        const base = idItem.pairGroup === "twilio" && idItem.finding.id === "twilio-account-sid" ? secretItem.finding : idItem.finding;
        const notes = [
          ...base.notes ?? [],
          `Paired credentials found on lines ${idItem.finding.line} and ${secretItem.finding.line}.`
        ];
        const secretVariables = [
          ...idItem.finding.secretClass === "secret" ? idItem.finding.variables : [],
          ...secretItem.finding.secretClass === "secret" ? secretItem.finding.variables : []
        ];
        merged.push({
          finding: {
            ...base,
            variable: `${idItem.finding.variable} + ${secretItem.finding.variable}`,
            variables: [...idItem.finding.variables, ...secretItem.finding.variables],
            line: Math.min(idItem.finding.line, secretItem.finding.line),
            redactedValue: `${idItem.finding.redactedValue} + ${secretItem.finding.redactedValue}`,
            severity: higherSeverity,
            baseSeverity: higherSeverity,
            confidence: idItem.finding.confidence === "certain" || secretItem.finding.confidence === "certain" ? "certain" : "likely",
            secretClass: "secret",
            notes
          },
          secretVariables,
          valueHash: secretItem.valueHash,
          secretLocation: secretItem.location,
          relatedLocation: idItem.location,
          aliasSource: secretItem.finding
        });
        continue;
      }
    }
    consumed.add(i);
    merged.push({
      finding: current.finding,
      secretVariables: current.secretVariables ?? current.finding.variables,
      valueHash: current.valueHash,
      secretLocation: current.location,
      relatedLocation: current.relatedLocation,
      aliasSource: current.aliasSource
    });
  }
  return merged;
}
function compareLocations(a, b) {
  return (a.file ?? "").localeCompare(b.file ?? "") || a.line - b.line;
}
function compareSeverity(a, b) {
  return SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
}
function compareAliasSources(a, b) {
  return compareSeverity(a, b) || a.id.localeCompare(b.id) || compareLocations(a, b);
}
function locationRank(item, location) {
  const publicExposure = item.finding.publicExposure && item.secretVariables.includes(location.variable) && getPublicPrefix(location.variable) !== void 0;
  return {
    publicExposure: Number(publicExposure),
    secretBearing: Number(location === item.secretLocation)
  };
}
function groupDuplicates(items) {
  const findings = [];
  const byValue = /* @__PURE__ */ new Map();
  for (const item of items) {
    if (item.valueHash === void 0) {
      findings.push(item.finding);
      continue;
    }
    const group = byValue.get(item.valueHash);
    if (group)
      group.push(item);
    else
      byValue.set(item.valueHash, [item]);
  }
  for (const group of byValue.values()) {
    if (new Set(group.map(({ finding }) => finding.file)).size === 1) {
      for (const { finding, inferred } of group) {
        if (!inferred)
          findings.push(finding);
      }
      continue;
    }
    group.sort((a, b) => compareSeverity(a.finding, b.finding) || Number(b.finding.publicExposure) - Number(a.finding.publicExposure) || Number(!!b.relatedLocation) - Number(!!a.relatedLocation) || compareLocations(a.finding, b.finding));
    const strongest = group[0];
    const pair2 = group.find(({ relatedLocation }) => relatedLocation);
    const representative = pair2?.finding ?? strongest.finding;
    const exposed = strongest.finding.publicExposure && !representative.publicExposure ? applyPublicPrefixCheck(representative, strongest.secretVariables) : representative;
    const baseSeverity = group.reduce((highest, { finding }) => SEVERITY_RANK[finding.baseSeverity] > SEVERITY_RANK[highest] ? finding.baseSeverity : highest, representative.baseSeverity);
    const locations = group.flatMap((item) => {
      const locations2 = item.relatedLocation ? [item.secretLocation, item.relatedLocation] : [item.secretLocation];
      return locations2.map((location) => ({ location, rank: locationRank(item, location) }));
    }).sort((a, b) => b.rank.publicExposure - a.rank.publicExposure || b.rank.secretBearing - a.rank.secretBearing || compareLocations(a.location, b.location)).map(({ location }) => location);
    findings.push({ ...exposed, severity: strongest.finding.severity, baseSeverity, locations });
  }
  return findings;
}
function buildSummary(totalEntries, findings, suppressedFindings) {
  const counts = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0
  };
  let highestSeverity = null;
  let publicExposures = 0;
  for (const f of findings) {
    counts[f.severity]++;
    if (f.publicExposure) {
      publicExposures++;
    }
    if (highestSeverity === null || SEVERITY_RANK[f.severity] > SEVERITY_RANK[highestSeverity]) {
      highestSeverity = f.severity;
    }
  }
  return {
    totalEntries,
    totalFindings: findings.length,
    suppressedFindings,
    counts,
    highestSeverity,
    publicExposures
  };
}
function scanFiles(inputs, options = {}) {
  const nowMs = options.nowMs ?? Date.now();
  const scannedAt = options.scannedAt ?? new Date(nowMs).toISOString();
  const paired = [];
  const allWarnings = [];
  const fileNames = [];
  const unmatched = [];
  let totalEntries = 0;
  for (const input of inputs) {
    if (input.file) {
      fileNames.push(input.file);
    }
    const { entries, warnings } = parseEnv(input.content);
    totalEntries += entries.length;
    allWarnings.push(...warnings);
    const tagged = [];
    for (const entry of entries) {
      const location = { file: input.file, variable: entry.key, line: entry.line };
      const rule = matchProviderRule(entry);
      const restUrl = rule ? findUpstashRestUrl(rule, entry, entries) : void 0;
      const finding = rule ? findingFromRule(rule, entry, nowMs, input.file, restUrl) : analyzeJwt(entry, input.file, nowMs) ?? analyzeConnectionString(entry, input.file) ?? analyzeHeuristic(entry, input.file);
      if (!finding) {
        if (inputs.length > 1) {
          unmatched.push({ ...location, valueHash: hashValue(entry.value) });
        }
        continue;
      }
      const valueHash = inputs.length > 1 && finding.secretClass === "secret" ? hashValue(entry.value) : void 0;
      tagged.push({
        finding,
        location,
        valueHash,
        secretVariables: restUrl ? [entry.key] : void 0,
        relatedLocation: restUrl ? { file: input.file, variable: restUrl.key, line: restUrl.line } : void 0,
        aliasSource: valueHash !== void 0 && restUrl && rule ? findingFromRule(rule, entry, nowMs, input.file) : void 0,
        pairGroup: rule?.pairGroup,
        pairRole: rule?.pairRole
      });
    }
    paired.push(...mergePairedFindings(tagged));
  }
  let suppressedFindings = 0;
  const unsuppressed = [];
  function retain(item) {
    const finding = applyPublicPrefixCheck(item.finding, item.secretVariables);
    if (options.ignore?.(finding)) {
      suppressedFindings++;
      return false;
    }
    unsuppressed.push({ ...item, finding });
    return true;
  }
  const retainedSources = /* @__PURE__ */ new Map();
  for (const item of paired) {
    if (!retain(item) || item.valueHash === void 0)
      continue;
    const source = item.aliasSource ?? item.finding;
    const existing = retainedSources.get(item.valueHash);
    if (!existing || compareAliasSources(source, existing) < 0)
      retainedSources.set(item.valueHash, source);
  }
  for (const { valueHash, ...location } of unmatched) {
    const source = retainedSources.get(valueHash);
    if (!source)
      continue;
    const finding = { ...source, ...location, variables: [location.variable] };
    retain({ finding, secretVariables: finding.variables, valueHash, secretLocation: location, inferred: true });
  }
  const findings = groupDuplicates(unsuppressed).sort((a, b) => compareSeverity(a, b) || compareLocations(a, b));
  return {
    version: CORE_VERSION,
    scannedAt,
    files: fileNames,
    findings,
    warnings: allWarnings,
    summary: buildSummary(totalEntries, findings, suppressedFindings)
  };
}
function shouldFail(report, failOn) {
  const threshold = SEVERITY_RANK[failOn];
  return report.findings.some((f) => SEVERITY_RANK[f.severity] >= threshold);
}

// packages/cli/dist/live-aws.js
import { createHash as createHash2, createHmac } from "node:crypto";

// packages/cli/dist/live-request.js
import { setTimeout as delay } from "node:timers/promises";
var TARGETS = {
  GitHub: { method: "GET", url: "https://api.github.com/user" },
  AWS: Object.freeze({
    method: "POST",
    url: "https://sts.amazonaws.com/",
    body: "Action=GetCallerIdentity&Version=2011-06-15"
  }),
  Stripe: { method: "GET", url: "https://api.stripe.com/v1/account" },
  Slack: { method: "POST", url: "https://slack.com/api/auth.test" },
  OpenAI: { method: "GET", url: "https://api.openai.com/v1/models" }
};
var AWS_IDENTITY_TARGET = TARGETS.AWS;
function unverified(message) {
  return { verified: false, message, scopeAvailability: "unknown" };
}
function createLiveRequest(announce) {
  let nextRequestAt = 0;
  return async (provider, headers, inspect) => {
    const target = TARGETS[provider];
    const remaining = nextRequestAt - performance.now();
    if (remaining > 0)
      await delay(Math.ceil(remaining));
    nextRequestAt = performance.now() + 250;
    announce(`dotscope: live ${provider} ${target.method} ${target.url}${provider === "AWS" ? " (sts:GetCallerIdentity)" : ""}
`);
    const signal = AbortSignal.timeout(5e3);
    let response;
    try {
      response = await fetch(target.url, {
        method: target.method,
        body: "body" in target ? target.body : void 0,
        headers,
        redirect: "manual",
        signal
      });
      if (response.status === 401 || response.status === 403) {
        return unverified(`Authentication or permission refused (HTTP ${response.status}).`);
      }
      if (response.status >= 300 && response.status < 400) {
        return unverified("Redirect refused.");
      }
      if (response.status === 429)
        return unverified("Rate limited (HTTP 429).");
      if (!response.ok)
        return unverified(`Provider returned HTTP ${response.status}.`);
      return await inspect(response);
    } catch {
      return unverified(signal.aborted ? "Request timed out." : "Request or response could not be processed.");
    } finally {
      if (response?.body && !response.body.locked && !response.bodyUsed) {
        void response.body.cancel().catch(() => {
        });
      }
    }
  };
}

// packages/cli/dist/live-aws.js
var STS_REGION = "us-east-1";
var STS_SERVICE = "sts";
function sha256(text) {
  return createHash2("sha256").update(text).digest("hex");
}
function hmac(key, text) {
  return createHmac("sha256", key).update(text).digest();
}
function signIdentityRequest(accessKey, secretKey, sessionToken, now) {
  const endpoint = new URL(AWS_IDENTITY_TARGET.url);
  const timestamp = now.toISOString().replace(/[-:]|\.\d{3}/g, "");
  const date = timestamp.slice(0, 8);
  const headers = {
    "content-type": "application/x-www-form-urlencoded; charset=utf-8",
    host: endpoint.host,
    "x-amz-date": timestamp
  };
  if (sessionToken)
    headers["x-amz-security-token"] = sessionToken;
  const names = Object.keys(headers).sort();
  const signedHeaders = names.join(";");
  const canonicalHeaders = names.map((name) => `${name}:${headers[name]}
`).join("");
  const canonicalRequest = [
    AWS_IDENTITY_TARGET.method,
    endpoint.pathname,
    "",
    canonicalHeaders,
    signedHeaders,
    sha256(AWS_IDENTITY_TARGET.body)
  ].join("\n");
  const scope = `${date}/${STS_REGION}/${STS_SERVICE}/aws4_request`;
  const stringToSign = ["AWS4-HMAC-SHA256", timestamp, scope, sha256(canonicalRequest)].join("\n");
  const signingKey = hmac(hmac(hmac(hmac(`AWS4${secretKey}`, date), STS_REGION), STS_SERVICE), "aws4_request");
  const signature = hmac(signingKey, stringToSign).toString("hex");
  headers.authorization = `AWS4-HMAC-SHA256 Credential=${accessKey}/${scope}, SignedHeaders=${signedHeaders}, Signature=${signature}`;
  return headers;
}
function checkAws(request, accessKey, secretKey, sessionToken, safe) {
  if (sessionToken && !/^[A-Za-z0-9/+=]+$/.test(sessionToken)) {
    return unverified("AWS session token format not recognized.");
  }
  return request("AWS", signIdentityRequest(accessKey, secretKey, sessionToken, /* @__PURE__ */ new Date()), async (response) => {
    const xml = await response.text();
    const result = xml.match(/<GetCallerIdentityResult>([\s\S]*?)<\/GetCallerIdentityResult>/)?.[1];
    const account = result?.match(/<Account>([0-9]{12})<\/Account>/)?.[1];
    const arn = result?.match(/<Arn>(arn:[\w:/+=,.@-]+)<\/Arn>/)?.[1];
    if (!account || !arn)
      return unverified("Unexpected AWS identity response.");
    const principal = arn.endsWith(":root") ? "root" : arn.includes(":user/") ? "IAM user" : arn.includes(":assumed-role/") || arn.includes(":role/") ? "IAM role" : "principal";
    const userId = safe(result?.match(/<UserId>([^<]+)<\/UserId>/)?.[1]);
    const identity = `AWS account ${safe(account) ?? "[redacted]"}; ${principal} ARN ${safe(arn) ?? "[redacted]"}`;
    return {
      verified: true,
      identity,
      message: `${identity}${userId ? `; user ID ${userId}` : ""}.`,
      scopeAvailability: "unavailable",
      scopeNote: "AWS sts:GetCallerIdentity returns caller identity only and does not expose IAM policies or permissions."
    };
  });
}

// packages/cli/dist/live.js
var GITHUB_RULES = /* @__PURE__ */ new Set([
  "github-classic-pat",
  "github-fine-grained-pat",
  "github-oauth-token",
  "github-app-token"
]);
var STRIPE_RULES = /* @__PURE__ */ new Set([
  "stripe-live-secret",
  "stripe-test-secret",
  "stripe-live-restricted",
  "stripe-test-restricted"
]);
var SLACK_RULES = /* @__PURE__ */ new Set(["slack-user-token", "slack-bot-token", "slack-app-token"]);
var OPENAI_RULES = /* @__PURE__ */ new Set([
  "openai-admin-key",
  "openai-project-key",
  "openai-service-account-key",
  "openai-legacy-key"
]);
var AWS_RULES = /* @__PURE__ */ new Set(["aws-access-key-id", "aws-sts-access-key-id", "aws-secret-access-key"]);
var AWS_PAIR_RULES = PROVIDER_RULES.filter((rule) => AWS_RULES.has(rule.id));
var MAX_FIELD_LENGTH = 4096;
var recordedLiveNotes = /* @__PURE__ */ new WeakMap();
function formatLiveNote(live) {
  return `Live ${live.status === "verified" ? "verified" : "not verified"}: ${live.summary}`;
}
function isLiveNote(finding, note) {
  return recordedLiveNotes.get(finding) === note || finding.live !== void 0 && note === formatLiveNote(finding.live);
}
function providerFor(id) {
  if (GITHUB_RULES.has(id))
    return "GitHub";
  if (AWS_RULES.has(id))
    return "AWS";
  if (STRIPE_RULES.has(id))
    return "Stripe";
  if (SLACK_RULES.has(id))
    return "Slack";
  if (OPENAI_RULES.has(id))
    return "OpenAI";
  return void 0;
}
function safeField(value, secrets) {
  if (typeof value !== "string" || value.length > MAX_FIELD_LENGTH || !/^[\x20-\x7e]+$/.test(value))
    return;
  for (const secret of secrets) {
    if (secret && value.includes(secret))
      return "[redacted]";
  }
  return value;
}
function oauthScopes(response, safe, missingNote) {
  const header = response.headers.get("X-OAuth-Scopes");
  if (header === null)
    return { scopeAvailability: "unavailable", scopeNote: missingNote };
  const unreadable = {
    scopeAvailability: "unavailable",
    scopeNote: "X-OAuth-Scopes did not contain readable scope names."
  };
  if (header.length > MAX_FIELD_LENGTH)
    return unreadable;
  const listed = header.split(",").map((scope) => scope.trim()).filter(Boolean);
  if (listed.length === 0) {
    return { scopes: [], scopeAvailability: "none", scopeNote: "No OAuth scopes listed in X-OAuth-Scopes." };
  }
  const scopes = listed.map(safe).filter((scope) => scope !== void 0);
  if (scopes.length === 0)
    return unreadable;
  return { scopes, scopeAvailability: "reported" };
}
async function responseObject(response) {
  const data = await response.json();
  return data !== null && typeof data === "object" && !Array.isArray(data) ? data : null;
}
async function checkBearer(request, provider, finding, token, safe) {
  const headers = { authorization: `Bearer ${token}` };
  switch (provider) {
    case "GitHub":
      return request(provider, { ...headers, accept: "application/vnd.github+json" }, async (response) => {
        const data = await responseObject(response);
        const login = safe(data?.login);
        const type = safe(data?.type);
        const identity = login ? `login ${login}${type ? ` (${type})` : ""}` : void 0;
        const message = `${finding.keyType} accepted by /user${identity ? `; ${identity}` : ""}.`;
        if (finding.id === "github-fine-grained-pat") {
          return {
            verified: true,
            identity,
            message,
            scopeAvailability: "unavailable",
            scopeNote: "GitHub /user does not expose repository list or granular permissions for fine-grained PATs."
          };
        }
        const scope = oauthScopes(response, safe, "Provider did not return X-OAuth-Scopes for this token.");
        const listed = scope.scopes?.length ? safe(scope.scopes.join(", ")) : void 0;
        return {
          verified: true,
          identity,
          ...scope,
          message: listed ? `${message} OAuth scopes: ${listed}.` : message
        };
      });
    case "Stripe":
      return request(provider, headers, async (response) => {
        const data = await responseObject(response);
        if (typeof data?.id !== "string" || !/^acct_[A-Za-z0-9]+$/.test(data.id)) {
          return unverified("Unexpected Stripe account response.");
        }
        const mode = finding.id.startsWith("stripe-live-") ? "Live" : "Test";
        const account = safe(data.id) ?? "[unavailable]";
        const identity = `${mode} mode; Stripe account ${account}`;
        const capabilities = [
          typeof data.charges_enabled === "boolean" ? `charges ${data.charges_enabled ? "enabled" : "disabled"}` : void 0,
          typeof data.payouts_enabled === "boolean" ? `payouts ${data.payouts_enabled ? "enabled" : "disabled"}` : void 0
        ].filter(Boolean);
        const restricted = finding.id.endsWith("-restricted");
        return {
          verified: true,
          identity,
          message: `${identity}${capabilities.length ? `; ${capabilities.join(", ")}` : ""}.`,
          scopeAvailability: restricted ? "unavailable" : "full",
          scopeNote: restricted ? "Stripe /v1/account does not expose granular permissions for restricted keys." : "Standard Stripe secret keys carry full account access rather than granular scopes."
        };
      });
    case "Slack":
      return request(provider, headers, async (response) => {
        const data = await responseObject(response);
        if (data?.ok !== true)
          return unverified("Slack auth.test did not verify this token.");
        const team = safe(data.team) ?? safe(data.team_id) ?? "not reported";
        const user = safe(data.user) ?? safe(data.user_id) ?? "not reported";
        const bot = safe(data.bot_id);
        const identity = `Workspace: ${team}; user: ${user}${bot ? `; bot: ${bot}` : ""}`;
        const scope = oauthScopes(response, safe, "Slack auth.test did not return X-OAuth-Scopes for this token.");
        const listed = scope.scopes?.length ? safe(scope.scopes.join(", ")) : void 0;
        return {
          verified: true,
          identity,
          ...scope,
          message: `${identity}.${listed ? ` OAuth scopes: ${listed}.` : ""}`
        };
      });
    case "OpenAI":
      return request(provider, headers, async (response) => {
        const data = await responseObject(response);
        const count = Array.isArray(data?.data) ? data.data.length : void 0;
        return {
          verified: true,
          message: `Key accepted by /v1/models${count === void 0 ? "" : ` (${count} ${count === 1 ? "model" : "models"} accessible)`}. Type from prefix: ${finding.keyType}.`,
          scopeAvailability: "unavailable",
          scopeNote: "OpenAI /v1/models does not expose granular key permissions or project/organization scopes."
        };
      });
  }
}
function checkAwsFinding(request, finding, entries, safe, cached) {
  if (finding.variables.length !== 2)
    return unverified("AWS key ID and secret must be paired in the same file.");
  const [accessVariable, secretVariable] = finding.variables;
  const accessEntries = entries.filter((entry) => entry.key === accessVariable);
  const secretEntries = entries.filter((entry) => entry.key === secretVariable);
  const candidates = entries.filter((entry) => AWS_PAIR_RULES.some((rule) => (!rule.keyNamePattern || rule.keyNamePattern.test(entry.key)) && rule.pattern.test(entry.value.trim())));
  if (accessEntries.length !== 1 || secretEntries.length !== 1 || candidates.length !== 2) {
    return unverified("AWS key pairing is ambiguous; check one credential pair per file.");
  }
  const access = accessEntries[0].value.trim();
  const secret = secretEntries[0].value.trim();
  let session;
  if (finding.id === "aws-sts-access-key-id") {
    const sessions = entries.filter((entry) => entry.key === "AWS_SESSION_TOKEN");
    session = sessions.length === 1 ? sessions[0].value.trim() : void 0;
    if (!session)
      return unverified("Temporary AWS credentials require one AWS_SESSION_TOKEN in the same file.");
  }
  const credentials = [access, secret, ...session ? [session] : []];
  return cached(JSON.stringify(["AWS", ...credentials]), () => checkAws(request, access, secret, session, (value) => {
    const field = safeField(value, credentials);
    return field === "[redacted]" ? field : safe(field);
  }));
}
async function verifyFindings(report, inputs, announce) {
  const entriesByFile = new Map(inputs.map((input) => [input.file, parseEnv(input.content).entries]));
  const secrets = /* @__PURE__ */ new Set();
  for (const finding of report.findings) {
    if (finding.secretClass !== "secret")
      continue;
    for (const entry of entriesByFile.get(finding.file) ?? []) {
      if (finding.variables.includes(entry.key) && (finding.variables.length > 1 || entry.line === finding.line)) {
        secrets.add(entry.value.trim());
      }
    }
  }
  const safe = (value) => safeField(value, secrets);
  const request = createLiveRequest(announce);
  const results = /* @__PURE__ */ new Map();
  const cached = async (key, check) => {
    const existing = results.get(key);
    if (existing)
      return existing;
    const result = await check();
    results.set(key, result);
    return result;
  };
  for (const finding of report.findings) {
    const provider = providerFor(finding.id);
    if (!provider)
      continue;
    const entries = entriesByFile.get(finding.file) ?? [];
    let result;
    if (provider === "AWS") {
      result = await checkAwsFinding(request, finding, entries, safe, cached);
    } else {
      const token = entries.find((entry) => entry.line === finding.line && entry.key === finding.variable)?.value.trim();
      if (!token)
        continue;
      result = await cached(JSON.stringify([provider, token]), () => checkBearer(request, provider, finding, token, safe));
    }
    finding.live = {
      status: result.verified ? "verified" : "not-verified",
      provider,
      tokenType: finding.keyType,
      identity: result.identity,
      scopes: result.scopes,
      scopeAvailability: result.scopeAvailability,
      scopeNote: result.scopeNote,
      summary: result.message
    };
    if (result.verified)
      finding.confidence = "verified";
    const note = formatLiveNote(finding.live);
    (finding.notes ??= []).push(note);
    recordedLiveNotes.set(finding, note);
  }
}

// packages/cli/dist/format.js
var ANSI = {
  reset: "\x1B[0m",
  bold: "\x1B[1m",
  dim: "\x1B[2m",
  red: "\x1B[31m",
  yellow: "\x1B[33m",
  cyan: "\x1B[36m",
  green: "\x1B[32m",
  magenta: "\x1B[35m",
  bgRed: "\x1B[41m\x1B[37m"
};
function paint(text, code, color) {
  return color ? `${code}${text}${ANSI.reset}` : text;
}
function sanitizeTerminal(input) {
  return input.replace(/\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)/g, "").replace(/\x1b\[[0-9;?]*[ -/]*[@-~]/g, "").replace(/[\x00-\x1f\x7f-\x9f]/g, " ");
}
function formatSeverityBadge(severity, color) {
  const label = severity.toUpperCase().padEnd(8);
  if (!color)
    return label;
  switch (severity) {
    case "critical":
      return `${ANSI.bold}${ANSI.bgRed} ${severity.toUpperCase()} ${ANSI.reset}`;
    case "high":
      return `${ANSI.bold}${ANSI.red}${label}${ANSI.reset}`;
    case "medium":
      return `${ANSI.bold}${ANSI.yellow}${label}${ANSI.reset}`;
    case "low":
      return `${ANSI.cyan}${label}${ANSI.reset}`;
    case "info":
      return `${ANSI.dim}${label}${ANSI.reset}`;
  }
}
function truncate(str, max) {
  if (str.length <= max)
    return str;
  return `${str.slice(0, max - 1)}\u2026`;
}
function renderSummaryTable(findings, color) {
  const headers = ["SEVERITY", "VARIABLE", "PROVIDER", "VALUE", "CONF", "EXPOSURE"];
  const rows = findings.map((f) => [
    f.severity.toUpperCase(),
    truncate(sanitizeTerminal(f.variable), 34),
    truncate(sanitizeTerminal(f.provider), 18),
    truncate(sanitizeTerminal(f.redactedValue), 28),
    f.confidence,
    f.publicExposure ? `PUBLIC (${sanitizeTerminal(f.publicPrefix ?? "")}*)` : f.secretClass === "publishable" ? "publishable" : "server"
  ]);
  const widths = headers.map((h, col) => Math.max(h.length, ...rows.map((r) => (r[col] ?? "").length)));
  const headerLine = headers.map((h, col) => h.padEnd(widths[col])).join("  ");
  const separator = widths.map((w) => "-".repeat(w)).join("  ");
  const lines = [
    paint(headerLine, ANSI.bold, color),
    paint(separator, ANSI.dim, color)
  ];
  for (let i = 0; i < findings.length; i++) {
    const f = findings[i];
    const r = rows[i];
    const sevCell = color ? formatSeverityBadge(f.severity, true).padEnd(widths[0] + (f.severity === "critical" ? 16 : 13)) : r[0].padEnd(widths[0]);
    const rest = r.slice(1).map((cell, idx) => {
      const padded = cell.padEnd(widths[idx + 1]);
      if (idx === 4 && f.publicExposure) {
        return paint(padded, `${ANSI.bold}${ANSI.red}`, color);
      }
      return padded;
    }).join("  ");
    lines.push(`${sevCell}  ${rest}`);
  }
  return lines.join("\n");
}
function renderFindingDetail(f, index, color) {
  const location = f.file ? `${sanitizeTerminal(f.file)}:${f.line}` : `line ${f.line}`;
  const title = `${index + 1}. [${f.severity.toUpperCase()}] ${sanitizeTerminal(f.variable)} \u2014 ${sanitizeTerminal(f.provider)} ${sanitizeTerminal(f.keyType)}`;
  const value = `Value: ${sanitizeTerminal(f.redactedValue)}  |  Confidence: ${f.confidence}`;
  const lines = [
    paint(title, ANSI.bold, color),
    ...f.locations ? [
      `   ${value}`,
      "   Locations:",
      ...f.locations.map(({ file, line, variable }) => `     ${file ? `${sanitizeTerminal(file)}:${line}` : `line ${line}`}  ${sanitizeTerminal(variable)}`)
    ] : [`   Location:  ${location}  |  ${value}`],
    `   Impact:    ${sanitizeTerminal(f.impact)}`,
    `   Safe scope: ${sanitizeTerminal(f.smallestSafeScope)}`
  ];
  for (const note of f.notes ?? []) {
    if (!isLiveNote(f, note))
      lines.push(`   Note:      ${sanitizeTerminal(note)}`);
  }
  if (f.live) {
    const liveStatus = f.live.status === "verified" ? "verified" : "not verified";
    lines.push(`   Live:      ${liveStatus}: ${sanitizeTerminal(f.live.summary)}`);
    if (f.live.scopeNote && !f.live.summary.includes(f.live.scopeNote)) {
      lines.push(`   Scopes:    ${sanitizeTerminal(f.live.scopeNote)}`);
    }
  }
  if (f.fixSteps.length > 0) {
    lines.push("   Fix:");
    f.fixSteps.forEach((step, idx) => {
      lines.push(`     ${idx + 1}. ${sanitizeTerminal(step)}`);
    });
  }
  if (f.createKeyUrl || f.revokeKeyUrl) {
    const links = [];
    if (f.createKeyUrl)
      links.push(`Create: ${sanitizeTerminal(f.createKeyUrl)}`);
    if (f.revokeKeyUrl && f.revokeKeyUrl !== f.createKeyUrl) {
      links.push(`Revoke: ${sanitizeTerminal(f.revokeKeyUrl)}`);
    }
    lines.push(`   Links:     ${links.join("  |  ")}`);
  }
  return lines.join("\n");
}
function formatTable(report, options) {
  const { color } = options;
  const out = [];
  out.push(paint(options.live ? `dotscope v${report.version} \u2014 .env secret impact report (live checks enabled)` : `dotscope v${report.version} \u2014 offline .env secret impact report (zero network calls)`, ANSI.bold, color));
  const fileList = report.files.length > 0 ? report.files.map((f) => sanitizeTerminal(f)).join(", ") : "(stdin)";
  const { counts, totalEntries, totalFindings, suppressedFindings, publicExposures } = report.summary;
  out.push(`Files: ${fileList} (${totalEntries} variable${totalEntries === 1 ? "" : "s"} parsed)`);
  out.push(`Suppressed findings: ${suppressedFindings}`);
  if (report.warnings.length > 0) {
    out.push("");
    out.push(paint("Parser warnings:", ANSI.yellow, color));
    for (const w of report.warnings) {
      out.push(`  line ${w.line}: ${sanitizeTerminal(w.message)}`);
    }
  }
  if (totalFindings === 0) {
    out.push("");
    out.push(paint(suppressedFindings > 0 ? "No unsuppressed findings." : "No secrets or exposure issues found.", ANSI.green, color));
    return out.join("\n") + "\n";
  }
  const countParts = ["critical", "high", "medium", "low", "info"].filter((s) => counts[s] > 0).map((s) => `${counts[s]} ${s}`);
  out.push(`Findings: ${totalFindings} (${countParts.join(", ")})${publicExposures > 0 ? ` \u2014 ${publicExposures} browser-exposed` : ""}`);
  out.push("");
  out.push(renderSummaryTable(report.findings, color));
  out.push("");
  out.push(paint("Details & smallest safe scopes:", ANSI.bold, color));
  report.findings.forEach((f, idx) => {
    out.push("");
    out.push(renderFindingDetail(f, idx, color));
  });
  return out.join("\n") + "\n";
}
function formatJson(report) {
  return JSON.stringify(report, null, 2) + "\n";
}

// packages/cli/dist/ignore.js
import { existsSync, readFileSync } from "node:fs";
import { dirname, relative, resolve, sep as sep2 } from "node:path";

// packages/cli/dist/ignore-patterns.js
import { posix } from "node:path";

// node_modules/balanced-match/dist/esm/index.js
var range = (a, b, str) => {
  let begs, beg, left, right = void 0, result;
  let ai = str.indexOf(a);
  let bi = str.indexOf(b, ai + 1);
  let i = ai;
  if (ai >= 0 && bi > 0) {
    if (a === b) {
      return [ai, bi];
    }
    begs = [];
    left = str.length;
    while (i >= 0 && !result) {
      if (i === ai) {
        begs.push(i);
        ai = str.indexOf(a, i + 1);
      } else if (begs.length === 1) {
        const r = begs.pop();
        if (r !== void 0)
          result = [r, bi];
      } else {
        beg = begs.pop();
        if (beg !== void 0 && beg < left) {
          left = beg;
          right = bi;
        }
        bi = str.indexOf(b, i + 1);
      }
      i = ai < bi && ai >= 0 ? ai : bi;
    }
    if (begs.length && right !== void 0) {
      result = [left, right];
    }
  }
  return result;
};

// node_modules/brace-expansion/dist/esm/index.js
var escSlash = "\0SLASH" + Math.random().toFixed(16) + "\0";
var escOpen = "\0OPEN" + Math.random().toFixed(16) + "\0";
var escClose = "\0CLOSE" + Math.random().toFixed(16) + "\0";
var escComma = "\0COMMA" + Math.random().toFixed(16) + "\0";
var escPeriod = "\0PERIOD" + Math.random().toFixed(16) + "\0";
var escRewrittenClose = "\0RCLOS" + Math.random().toFixed(16) + "\0";
var escSlashPattern = new RegExp(escSlash, "g");
var escOpenPattern = new RegExp(escOpen, "g");
var escClosePattern = new RegExp(escClose, "g");
var escCommaPattern = new RegExp(escComma, "g");
var escPeriodPattern = new RegExp(escPeriod, "g");
var escRewrittenClosePattern = new RegExp(escRewrittenClose, "g");
var slashPattern = /\\\\/g;
var openPattern = /\\{/g;
var closePattern = /\\}/g;
var commaPattern = /\\,/g;
var periodPattern = /\\\./g;
var EXPANSION_MAX = 1e5;
var EXPANSION_MAX_LENGTH = 4e6;
var EXPANSION_MAX_DEPTH = 1e3;
var EXPANSION_MAX_REWRITES = 1e3;
var EXPANSION_MAX_STEPS = 2e7;
var CALL_STEPS = 16;
function numeric(str) {
  return !isNaN(str) ? parseInt(str, 10) : str.charCodeAt(0);
}
function escapeBraces(str) {
  if (str.indexOf("\\") === -1) {
    return str;
  }
  return str.replace(slashPattern, escSlash).replace(openPattern, escOpen).replace(closePattern, escClose).replace(commaPattern, escComma).replace(periodPattern, escPeriod);
}
function unescapeBraces(str) {
  if (str.indexOf("\0") === -1) {
    return str;
  }
  return str.replace(escSlashPattern, "\\").replace(escOpenPattern, "{").replace(escClosePattern, "}").replace(escRewrittenClosePattern, "}").replace(escCommaPattern, ",").replace(escPeriodPattern, ".");
}
function pushAll(target, items) {
  for (let i = 0; i < items.length; i++) {
    target.push(items[i]);
  }
}
function balancedWithBudget(str, masked, budget) {
  if (budget.remaining < 0) {
    return void 0;
  }
  const r = range("{", "}", masked);
  const unmatched = r !== void 0 && masked.indexOf("{") < r[0];
  budget.remaining -= r && !unmatched ? r[1] + 1 : str.length;
  if (!r || budget.remaining < 0) {
    return void 0;
  }
  return {
    end: r[1],
    pre: str.slice(0, r[0]),
    body: str.slice(r[0] + 1, r[1]),
    post: str.slice(r[1] + 1),
    unmatched
  };
}
function maskUnmatchedOpens(masked, budget) {
  budget.remaining -= masked.length;
  const open = [];
  for (let i = 0; i < masked.length; i++) {
    const c = masked.charCodeAt(i);
    if (c === 123) {
      open.push(i);
    } else if (c === 125 && open.length) {
      open.pop();
    }
  }
  let out = "";
  let last = 0;
  for (let i = 0; i < open.length; i++) {
    const at = open[i];
    out += masked.slice(last, at) + "\0";
    last = at + 1;
  }
  return out + masked.slice(last);
}
function commaSetFollows(str, budget) {
  budget.remaining -= str.length;
  if (budget.remaining < 0) {
    return false;
  }
  let close = false;
  for (let i = str.length - 1; i >= 0; i--) {
    const c = str.charCodeAt(i);
    if (c === 125) {
      close = true;
    } else if (c === 10 || c === 13 || c === 8232 || c === 8233) {
      close = false;
    } else if (c === 44 && close && str.charCodeAt(i + 1) !== 44) {
      return true;
    }
  }
  return false;
}
function hasTopLevelSeq(body) {
  if (body.indexOf("..") === -1) {
    return false;
  }
  let depth = 0;
  for (let i = 0; i < body.length; i++) {
    const c = body.charCodeAt(i);
    if (c === 123) {
      depth++;
    } else if (c === 125) {
      depth--;
    } else if (depth === 0 && c === 46 && body.charCodeAt(i + 1) === 46 && i + 2 < body.length && !body.startsWith(escRewrittenClose, i + 2)) {
      return true;
    }
  }
  return false;
}
function runsPast(str, budget) {
  const limit2 = Math.min(str.length, budget.remaining + 1);
  let depth = 0;
  let separated = false;
  for (let i = 0; i < limit2; i++) {
    const c = str.charCodeAt(i);
    if (c === 123) {
      depth++;
    } else if (c === 125) {
      if (depth > 0) {
        depth--;
      } else if (separated) {
        budget.remaining -= i + 1;
        return i;
      }
    } else if (depth === 0) {
      if (c === 44 || c === 46 && str.charCodeAt(i + 1) === 46 && str.charCodeAt(i + 2) !== 125 && !str.startsWith(escRewrittenClose, i + 2)) {
        separated = true;
      }
    }
  }
  budget.remaining -= str.length;
  return -1;
}
function parseCommaParts(str, budget) {
  const parts = [];
  let carry = "";
  for (; ; ) {
    const m = balancedWithBudget(str, str, budget);
    if (budget.remaining < 0) {
      return void 0;
    }
    if (!m) {
      const tail = str.split(",");
      tail[0] = carry + tail[0];
      pushAll(parts, tail);
      return parts;
    }
    const { pre, body, post } = m;
    const p = pre.split(",");
    p[0] = carry + p[0];
    p[p.length - 1] += "{" + body + "}";
    if (!post.length) {
      pushAll(parts, p);
      return parts;
    }
    carry = p.pop();
    pushAll(parts, p);
    str = post;
  }
}
function bound(value, fallback) {
  return value === void 0 || isNaN(value) ? fallback : value;
}
function expand(str, options = {}) {
  if (!str) {
    return [];
  }
  const max = bound(options.max, EXPANSION_MAX);
  const maxLength = bound(options.maxLength, EXPANSION_MAX_LENGTH);
  const maxDepth = bound(options.maxDepth, EXPANSION_MAX_DEPTH);
  const maxRewrites = bound(options.maxRewrites, EXPANSION_MAX_REWRITES);
  const maxSteps = bound(options.maxSteps, EXPANSION_MAX_STEPS);
  if (str.slice(0, 2) === "{}") {
    str = "\\{\\}" + str.slice(2);
  }
  const escaped = escapeBraces(str);
  const budget = { remaining: maxSteps, rewrote: false };
  const out = expand_(escaped, max, maxLength, maxDepth, 0, maxRewrites, budget, true);
  if (escaped === str && !budget.rewrote) {
    return out;
  }
  return out.map(unescapeBraces);
}
function embrace(str) {
  return "{" + str + "}";
}
function isPadded(el) {
  return /^-?0\d/.test(el);
}
function lte(i, y) {
  return i <= y;
}
function gte(i, y) {
  return i >= y;
}
function combine(acc, pre, values, max, maxLength, dropEmpties, budget) {
  const out = [];
  let length = 0;
  let nonEmpty;
  outer: for (let a = 0; a < acc.length; a++) {
    const prefix2 = acc[a] + pre;
    let vs = values;
    if (dropEmpties && !prefix2) {
      if (!nonEmpty)
        nonEmpty = values.filter((v) => v);
      vs = nonEmpty;
    }
    for (let v = 0; v < vs.length; v++) {
      if (out.length >= max)
        break outer;
      const expansion = prefix2 + vs[v];
      if (length + expansion.length > maxLength)
        break outer;
      out.push(expansion);
      length += expansion.length;
    }
  }
  budget.remaining -= out.length;
  return out;
}
function expandSequence(body, isAlphaSequence, max, maxLength, budget) {
  const n = body.split(/\.\./);
  const N = [];
  if (n[0] === void 0 || n[1] === void 0) {
    return N;
  }
  const x = numeric(n[0]);
  const y = numeric(n[1]);
  const width = Math.max(n[0].length, n[1].length);
  let incr = n.length === 3 && n[2] !== void 0 ? Math.max(Math.abs(numeric(n[2])), 1) : 1;
  let test = lte;
  const reverse = y < x;
  if (reverse) {
    incr *= -1;
    test = gte;
  }
  const pad = isPadded(n[0]) || isPadded(n[1]);
  const cost = pad ? width : 1;
  let length = 0;
  for (let i = x; test(i, y) && N.length < max; i += incr) {
    budget.remaining -= cost;
    if (budget.remaining < 0) {
      return void 0;
    }
    let c;
    if (isAlphaSequence) {
      c = String.fromCharCode(i);
      if (c === "\\") {
        c = "";
      }
    } else {
      c = String(i);
      if (pad) {
        const need = width - c.length;
        if (need > 0) {
          const z = new Array(need + 1).join("0");
          if (i < 0) {
            c = "-" + z + c.slice(1);
          } else {
            c = z + c;
          }
        }
      }
    }
    if (length + c.length > maxLength)
      break;
    N.push(c);
    length += c.length;
  }
  return N;
}
function expand_(str, max, maxLength, maxDepth, depth, maxRewrites, budget, isTop) {
  budget.remaining -= CALL_STEPS;
  if (depth > maxDepth) {
    return [str];
  }
  let acc = [""];
  let rewrites = 0;
  let dropEmpties = false;
  let firstGroup = true;
  let masked = str;
  let noCommaSet = false;
  let noRunsPast = false;
  let pending = "";
  for (; ; ) {
    const m = balancedWithBudget(str, masked, budget);
    if (!m) {
      const tail = pending + str;
      return combine(acc, tail, [""], max, maxLength, dropEmpties, budget);
    }
    if (m.unmatched) {
      masked = maskUnmatchedOpens(masked, budget);
    }
    const pre = pending + m.pre;
    const literal2 = () => combine(acc, pre + "{" + m.body + "}" + m.post, [""], max, maxLength, dropEmpties, budget);
    if (/\$$/.test(m.pre)) {
      pending = "";
      acc = combine(acc, pre + "{" + m.body + "}", [""], max, maxLength, dropEmpties && !m.post.length, budget);
      firstGroup = false;
      if (!m.post.length)
        break;
      str = m.post;
      masked = masked.slice(m.end + 1);
      continue;
    }
    const isNumericSequence = /^-?\d+\.\.-?\d+(?:\.\.-?\d+)?$/.test(m.body);
    const isAlphaSequence = /^[a-zA-Z]\.\.[a-zA-Z](?:\.\.-?\d+)?$/.test(m.body);
    const isSequence = isNumericSequence || isAlphaSequence;
    const isOptions = m.body.indexOf(",") >= 0;
    if (!isSequence && !isOptions) {
      if (m.post.length && !hasTopLevelSeq(m.body)) {
        if (!noCommaSet && rewrites < maxRewrites) {
          if (commaSetFollows(m.post, budget)) {
            rewrites++;
            budget.rewrote = true;
            str = m.pre + "{" + m.body + escRewrittenClose + m.post;
            masked = masked.slice(0, m.end) + escRewrittenClose + masked.slice(m.end + 1);
            isTop = true;
            continue;
          }
          if (budget.remaining < 0) {
            return literal2();
          }
          noCommaSet = true;
        }
        if (!noRunsPast) {
          const past = runsPast(m.post, budget);
          if (budget.remaining < 0) {
            return literal2();
          }
          if (past >= 0) {
            firstGroup = false;
            pending = pre + "{" + m.body + "}" + m.post.slice(0, past + 1);
            str = m.post.slice(past + 1);
            masked = masked.slice(m.end + 1 + past + 1);
            continue;
          }
          noRunsPast = true;
        }
      }
      firstGroup = false;
      pending = pre + "{" + m.body + "}";
      str = m.post;
      masked = masked.slice(m.end + 1);
      continue;
    }
    pending = "";
    if (firstGroup) {
      dropEmpties = isTop && !isSequence;
      firstGroup = false;
    }
    let values;
    if (isSequence) {
      values = expandSequence(m.body, isAlphaSequence, max, maxLength, budget);
      if (!values) {
        return literal2();
      }
    } else {
      let n = parseCommaParts(m.body, budget);
      if (!n) {
        return literal2();
      }
      if (n.length === 1 && n[0] !== void 0) {
        n = expand_(n[0], max, maxLength, maxDepth, depth + 1, maxRewrites, budget, false).map(embrace);
        if (budget.remaining < 0) {
          return literal2();
        }
        if (n.length === 1) {
          const next2 = combine(acc, pre + n[0], [""], max, maxLength, dropEmpties && !m.post.length, budget);
          if (budget.remaining < 0) {
            return literal2();
          }
          acc = next2;
          if (!m.post.length)
            break;
          str = m.post;
          masked = masked.slice(m.end + 1);
          continue;
        }
      }
      let dropsEmpties = dropEmpties && !m.post.length && !pre;
      for (let d = 0; dropsEmpties && d < acc.length; d++) {
        if (acc[d]) {
          dropsEmpties = false;
        }
      }
      values = [];
      let valuesLength = 0;
      outer: for (let j = 0; j < n.length; j++) {
        const expanded = expand_(n[j], max, maxLength, maxDepth, depth + 1, maxRewrites, budget, false);
        if (budget.remaining < 0) {
          return literal2();
        }
        for (let k = 0; k < expanded.length; k++) {
          const v = expanded[k];
          if (dropsEmpties && !v)
            continue;
          if (values.length >= max || valuesLength + v.length > maxLength) {
            break outer;
          }
          values.push(v);
          valuesLength += v.length;
        }
      }
    }
    const next = combine(acc, pre, values, max, maxLength, dropEmpties && !m.post.length, budget);
    if (budget.remaining < 0) {
      return literal2();
    }
    acc = next;
    if (!m.post.length)
      break;
    str = m.post;
    masked = masked.slice(m.end + 1);
  }
  return acc;
}

// node_modules/@isaacs/nonrecursive-glob-match/dist/esm/numeric-range.js
var digit = (a, b) => a === b ? { t: "lit", ch: String(a) } : { t: "class", re: new RegExp(`^[${a}-${b}]$`) };
var prefix = (d, alts) => alts.map((s) => [digit(d, d), ...s]);
var fixed = (a, b) => {
  if (!a)
    return [[]];
  let lo = +a[0];
  let hi = +b[0];
  const ra = a.slice(1);
  const rb = b.slice(1);
  if (lo === hi)
    return prefix(lo, fixed(ra, rb));
  const zeros = "0".repeat(ra.length);
  const nines = "9".repeat(ra.length);
  const out = [];
  if (ra !== zeros)
    out.push(...prefix(lo++, fixed(ra, nines)));
  const last = rb === nines ? [] : prefix(hi--, fixed(zeros, rb));
  if (lo <= hi) {
    out.push([digit(lo, hi), ...Array.from(ra, () => digit(0, 9))]);
  }
  out.push(...last);
  return out;
};
var nonneg = (a, b, width) => {
  if (width) {
    return fixed(String(a).padStart(width, "0"), String(b).padStart(width, "0"));
  }
  const out = [];
  for (let len = String(a).length; len <= String(b).length; len++) {
    const lo = Math.max(a, len === 1 ? 0 : 10 ** (len - 1));
    const hi = Math.min(b, 10 ** len - 1);
    out.push(...fixed(String(lo), String(hi)));
  }
  return out;
};
var numericRange = (loStr, hiStr) => {
  let lo = Number(loStr);
  let hi = Number(hiStr);
  if (!Number.isSafeInteger(lo) || !Number.isSafeInteger(hi))
    return;
  if (lo > hi)
    [lo, hi] = [hi, lo];
  const padded = /^-?0\d/.test(loStr) || /^-?0\d/.test(hiStr);
  const width = padded ? Math.max(loStr.length, hiStr.length) : 0;
  const out = [];
  if (lo < 0) {
    const neg = nonneg(Math.max(-hi, 1), -lo, width && width - 1);
    out.push(...neg.map((s) => [{ t: "lit", ch: "-" }, ...s]));
  }
  if (hi >= 0)
    out.push(...nonneg(Math.max(lo, 0), hi, width));
  return out;
};

// node_modules/@isaacs/nonrecursive-glob-match/dist/esm/parse-class.js
var posixClasses = {
  "[:alnum:]": ["\\p{L}\\p{Nl}\\p{Nd}"],
  "[:alpha:]": ["\\p{L}\\p{Nl}"],
  "[:ascii:]": ["\\x00-\\x7f"],
  "[:blank:]": ["\\p{Zs}\\t"],
  "[:cntrl:]": ["\\p{Cc}"],
  "[:digit:]": ["\\p{Nd}"],
  "[:graph:]": ["\\p{Z}\\p{C}", true],
  "[:lower:]": ["\\p{Ll}"],
  "[:print:]": ["\\p{C}", true],
  "[:punct:]": ["\\p{P}\\p{S}"],
  "[:space:]": ["\\p{Z}\\t\\r\\n\\v\\f"],
  "[:upper:]": ["\\p{Lu}"],
  "[:word:]": ["\\p{L}\\p{Nl}\\p{Nd}\\p{Pc}"],
  "[:xdigit:]": ["A-Fa-f0-9"]
};
var braceEscape = (s) => s.replace(/[[\]\\-]/g, "\\$&");
var noMatch = /$./;
var parseClass = (glob, position, nocase = false, form) => {
  const norm = (c) => {
    const n = form ? c.normalize(form) : c;
    return [...n].length === 1 ? n : c;
  };
  const pos = position;
  if (glob.charAt(pos) !== "[") {
    throw new Error("not in a brace expression");
  }
  const ranges = [];
  const negs = [];
  let i = pos + 1;
  let sawStart = false;
  let escaping = false;
  let negate = false;
  let endPos = pos;
  let rangeStart = "";
  WHILE: while (i < glob.length) {
    const c = String.fromCodePoint(glob.codePointAt(i));
    if ((c === "!" || c === "^") && i === pos + 1) {
      negate = true;
      i++;
      continue;
    }
    if (c === "]" && sawStart && !escaping) {
      endPos = i + 1;
      break;
    }
    sawStart = true;
    if (c === "\\") {
      if (!escaping) {
        escaping = true;
        i++;
        continue;
      }
    }
    if (c === "[" && !escaping) {
      for (const [cls, [unip, neg]] of Object.entries(posixClasses)) {
        if (glob.startsWith(cls, i)) {
          if (rangeStart) {
            return [noMatch, glob.length - pos];
          }
          i += cls.length;
          if (neg)
            negs.push(unip);
          else
            ranges.push(unip);
          continue WHILE;
        }
      }
    }
    escaping = false;
    const n = norm(c);
    if (rangeStart) {
      if (n.codePointAt(0) > rangeStart.codePointAt(0)) {
        ranges.push(braceEscape(rangeStart) + "-" + braceEscape(n));
      } else if (n === rangeStart) {
        ranges.push(braceEscape(n));
      }
      rangeStart = "";
      i += c.length;
      continue;
    }
    if (glob.startsWith("-]", i + c.length)) {
      ranges.push(braceEscape(n + "-"));
      i += c.length + 1;
      continue;
    }
    if (glob.startsWith("-", i + c.length)) {
      rangeStart = n;
      i += c.length + 1;
      continue;
    }
    ranges.push(braceEscape(n));
    i += c.length;
  }
  if (endPos < i) {
    return [noMatch, 0];
  }
  if (!ranges.length && !negs.length) {
    return [noMatch, glob.length - pos];
  }
  const sranges = "[" + (negate ? "^" : "") + ranges.join("") + "]";
  const snegs = "[" + (negate ? "" : "^") + negs.join("") + "]";
  const comb = "^" + (ranges.length && negs.length ? "(" + sranges + "|" + snegs + ")" : ranges.length ? sranges : snegs);
  return [new RegExp(comb, nocase ? "iu" : "u"), endPos - pos];
};

// node_modules/@isaacs/nonrecursive-glob-match/dist/esm/index.js
var MATCH = { t: "match", id: 0 };
var extTypes = "!?+*@";
var lit = (ch) => ({ t: "lit", ch });
var reEscape = (s) => s.replace(/[\\^$.*+?()[\]{}|/]/g, "\\$&");
var newFoldRe = (s) => new RegExp(`^${reEscape(s)}$`, "iu");
var foldCache = /* @__PURE__ */ new Map();
var foldRe = (ch) => {
  let re = foldCache.get(ch);
  if (!re) {
    re = newFoldRe(ch);
    if (foldCache.size >= 1e3)
      foldCache.clear();
    foldCache.set(ch, re);
  }
  return re;
};
var litMatch = (l, c) => {
  if (c === l.ch)
    return true;
  if (!l.re)
    return false;
  const code = c.charCodeAt(0);
  if (code >= 128)
    return l.re.test(c);
  const ascii = l.ascii ??= new Uint8Array(128);
  ascii[code] ||= l.re.test(c) ? 1 : 2;
  return ascii[code] === 1;
};
var tokenize = (p, nocase, noext, form, mark) => {
  const toks = [];
  for (let i = 0; i < p.length; ) {
    const c = String.fromCodePoint(p.codePointAt(i));
    if (mark) {
      const m = c === "\\" && p.startsWith(mark, i + 1) ? 1 : 0;
      if (m || c === mark) {
        const start = i + m + mark.length;
        const end = p.indexOf(mark, start);
        const r = /^(-?\d+)\.\.(-?\d+)$/.exec(p.slice(start, end));
        const alts = end !== -1 && r && numericRange(r[1], r[2]);
        if (alts) {
          toks.push({ t: "ext", type: "@", alts });
          i = end + mark.length;
          continue;
        }
      }
    }
    if (c === "\\") {
      const e = p.codePointAt(i + 1);
      const ch = e === void 0 ? c : String.fromCodePoint(e);
      toks.push(lit(ch));
      i += 1 + ch.length;
      continue;
    }
    if (c === "[") {
      const [re, consumed] = parseClass(p, i, nocase, form);
      if (consumed) {
        toks.push({ t: "class", re });
        i += consumed;
        continue;
      }
    }
    if (!noext && extTypes.includes(c) && p[i + 1] === "(") {
      toks.push({ t: "open", type: c });
      i += 2;
      continue;
    }
    toks.push(!noext && c === "|" ? { t: "bar" } : !noext && c === ")" ? { t: "close" } : c === "*" ? { t: "star" } : c === "?" ? { t: "any" } : lit(c));
    i += c.length;
  }
  return toks;
};
var pair = (toks) => {
  const pairs = /* @__PURE__ */ new Map();
  const stack = [];
  toks.forEach((tok, i) => {
    if (tok.t === "open")
      stack.push(i);
    else if (tok.t === "close" && stack.length)
      pairs.set(stack.pop(), i);
  });
  return pairs;
};
var build = (toks, pairs, start, end, top) => {
  let seq = [];
  const alts = [seq];
  for (let i = start; i < end; i++) {
    const tok = toks[i];
    const close = pairs.get(i);
    if (tok.t === "open" && close !== void 0) {
      const sub = build(toks, pairs, i + 1, close, false);
      seq.push({ t: "ext", type: tok.type, alts: sub });
      i = close;
    } else if (tok.t === "bar" && !top) {
      alts.push(seq = []);
    } else if (tok.t === "open") {
      seq.push(lit(tok.type), lit("("));
    } else if (tok.t === "bar") {
      seq.push(lit("|"));
    } else if (tok.t === "close") {
      seq.push(lit(")"));
    } else {
      seq.push(tok);
    }
  }
  return alts;
};
var normalize = (items, form) => {
  const out = [];
  let run = "";
  const flush = () => {
    for (const ch of run.normalize(form))
      out.push(lit(ch));
    run = "";
  };
  for (const it of items) {
    if (it.t === "lit") {
      run += it.ch;
      continue;
    }
    flush();
    out.push(it.t === "ext" ? { ...it, alts: it.alts.map((a) => normalize(a, form)) } : it);
  }
  flush();
  return out;
};
var compile = (items, nocase) => {
  let id = 1;
  const split = (out) => ({ t: "split", id: id++, out });
  const seq = (items2, next) => items2.reduceRight((next2, it) => item(it, next2), next);
  const item = (it, next) => {
    switch (it.t) {
      case "lit":
        const re = nocase ? foldRe(it.ch) : void 0;
        return { t: "lit", id: id++, ch: it.ch, re, next };
      case "any":
      case "star":
        return { t: it.t, id: id++, next };
      case "class":
        return { t: "class", id: id++, re: it.re, next };
    }
    const alts = (next2) => it.alts.map((a) => seq(a, next2));
    switch (it.type) {
      case "@":
        return split(alts(next));
      case "?":
        return split([next, ...alts(next)]);
      case "!":
        return { t: "neg", id: id++, sub: split(alts(MATCH)), next };
    }
    const after = split([]);
    const entry = split(alts(after));
    after.out.push(next, entry);
    return it.type === "*" ? after : entry;
  };
  const start = seq(items, MATCH);
  return [start, id];
};
var show = (start) => {
  const lines = [];
  const seen = /* @__PURE__ */ new Set();
  const ref = (n) => n.t === "match" ? "match" : String(n.id);
  const walk = (n, indent) => {
    if (n.t === "match" || seen.has(n))
      return;
    seen.add(n);
    const line = (desc) => lines.push(`${indent}${n.id}: ${desc}`);
    switch (n.t) {
      case "split":
        line(`split -> ${n.out.map(ref).join(", ")}`);
        for (const o of n.out)
          walk(o, indent);
        return;
      case "neg":
        line(`!(${ref(n.sub)}) -> ${ref(n.next)}`);
        walk(n.sub, indent + "  ");
        return walk(n.next, indent);
      case "lit":
        line(`${JSON.stringify(n.ch)} -> ${ref(n.next)}`);
        break;
      case "class":
        line(`${n.re} -> ${ref(n.next)}`);
        break;
      default:
        line(`${n.t === "any" ? "?" : "*"} -> ${ref(n.next)}`);
    }
    walk(n.next, indent);
  };
  walk(start, "");
  return [`start -> ${ref(start)}`, ...lines].join("\n");
};
var State = class {
  // set by the Sim, to mark the nodes that this state has
  gen;
  threads = [];
  match = false;
  runs = [];
  // the sorted ids of the threads, with 0 for a match, once the
  // state is done
  ids = [];
  constructor(gen) {
    this.gen = gen;
  }
  // no threads, so nothing more can match
  get dead() {
    return !this.threads.length && !this.match && !this.runs.length;
  }
};
var sameState = (a, b) => {
  if (a.ids.length !== b.ids.length)
    return false;
  if (a.runs.length !== b.runs.length)
    return false;
  if (a.ids.some((id, i) => id !== b.ids[i]))
    return false;
  return a.runs.every((r) => b.runs.some((o) => o.neg === r.neg && sameState(o.state, r.state)));
};
var marks = (size) => ({
  has: new Float64Array(size),
  seen: new Float64Array(size),
  gen: 0
});
var Sim = class {
  // `.` and `..` only match literal dots, even with `dot:true`
  dots;
  // the string starts with `.`, and `dot:true` is not set
  dotStart;
  #marks;
  constructor(dots, dotStart, marks2) {
    this.dots = dots;
    this.dotStart = dotStart;
    this.#marks = marks2;
  }
  state() {
    return new State(++this.#marks.gen);
  }
  // sort the ids of a state, once it has all of its threads
  done(state) {
    state.ids = state.threads.map((n) => n.id).sort((a, b) => a - b);
    if (state.match)
      state.ids.unshift(MATCH.id);
    return state;
  }
  // true the first time that the state walks through the node, so
  // that loops in the graph stop
  #visit(state, node) {
    const { seen } = this.#marks;
    if (seen[node.id] === state.gen)
      return false;
    seen[node.id] = state.gen;
    return true;
  }
  #addThread(state, node) {
    const { has } = this.#marks;
    if (has[node.id] === state.gen)
      return false;
    has[node.id] = state.gen;
    state.threads.push(node);
    return true;
  }
  // wildcards only match a leading dot if `dot:true`. In a negated
  // sub-pattern, this does not apply, because the negation itself
  // can not match a leading dot.
  restricted(i, top) {
    return top && (this.dots || this.dotStart && i === 0);
  }
  add(state, node, i, top) {
    switch (node.t) {
      case "split":
        if (!this.#visit(state, node))
          return;
        for (const o of node.out)
          this.add(state, o, i, top);
        return;
      case "neg":
        if (!this.#visit(state, node))
          return;
        const sub = this.state();
        this.add(sub, node.sub, i, false);
        this.done(sub);
        return this.addRun(state, { t: "run", neg: node, state: sub }, i, top);
      case "star":
        if (this.restricted(i, top))
          return;
        if (this.#addThread(state, node))
          this.add(state, node.next, i, top);
        return;
      case "match":
        state.match = true;
        return;
      default:
        this.#addThread(state, node);
    }
  }
  addRun(state, run, i, top) {
    for (const r of state.runs) {
      if (r.neg === run.neg && sameState(r.state, run.state))
        return;
    }
    state.runs.push(run);
    if (!run.state.match) {
      this.add(state, run.neg.next, i, top);
    }
  }
  // the threads after char `c`, at index `i`
  step(state, c, i, top) {
    const next = this.state();
    for (const th of state.threads) {
      switch (th.t) {
        case "lit":
          if (litMatch(th, c)) {
            this.add(next, th.next, i + 1, top);
          }
          break;
        case "any":
          if (!this.restricted(i, top))
            this.add(next, th.next, i + 1, top);
          break;
        case "class":
          if (!this.restricted(i, top) && th.re.test(c)) {
            this.add(next, th.next, i + 1, top);
          }
          break;
        case "star":
          if (!this.restricted(i, top))
            this.add(next, th, i + 1, top);
      }
    }
    if (!this.restricted(i, top)) {
      for (const run of state.runs) {
        if (run.state.dead) {
          this.addRun(next, run, i + 1, top);
          continue;
        }
        const sub = this.step(run.state, c, i, false);
        this.addRun(next, { t: "run", neg: run.neg, state: sub }, i + 1, top);
      }
    }
    return this.done(next);
  }
};
var stateKey = (state) => {
  const ids = state.ids.join();
  if (!state.runs.length)
    return ids;
  const runs = state.runs.map((r) => `${r.neg.id}(${stateKey(r.state)})`);
  return `${ids}|${runs.sort().join("|")}`;
};
var DFA_BUDGET = 1 << 18;
var Dfa = class {
  #start;
  #states = /* @__PURE__ */ new Map();
  #size = 0;
  #plain;
  #dotStart;
  #sim;
  #dotSim;
  constructor(start, marks2) {
    this.#start = start;
    this.#sim = new Sim(false, false, marks2);
    this.#dotSim = new Sim(false, true, marks2);
  }
  #make(state) {
    return {
      state,
      match: state.match,
      dead: state.dead,
      next: /* @__PURE__ */ new Map()
    };
  }
  #intern(state) {
    const key = stateKey(state);
    const found = this.#states.get(key);
    if (found)
      return found;
    if (this.#size > DFA_BUDGET)
      this.#clear();
    const d = this.#make(state);
    this.#states.set(key, d);
    this.#size += key.length + 1;
    return d;
  }
  #clear() {
    this.#states.clear();
    this.#size = 0;
    this.#plain = void 0;
    this.#dotStart = void 0;
  }
  start(dotStart) {
    if (dotStart) {
      if (this.#dotStart)
        return this.#dotStart;
      const state2 = this.#dotSim.state();
      this.#dotSim.add(state2, this.#start, 0, true);
      return this.#dotStart = this.#make(this.#dotSim.done(state2));
    }
    if (this.#plain)
      return this.#plain;
    const state = this.#sim.state();
    this.#sim.add(state, this.#start, 0, true);
    return this.#plain = this.#intern(this.#sim.done(state));
  }
  // the next state, after a miss in `d.ascii`
  next(d, c) {
    const code = c.charCodeAt(0);
    const found = code < 128 ? void 0 : d.next.get(c);
    if (found)
      return found;
    const n = d === this.#dotStart ? this.#intern(this.#dotSim.step(d.state, c, 0, true)) : this.#intern(this.#sim.step(d.state, c, 1, true));
    if (code < 128) {
      if (!d.ascii) {
        d.ascii = new Array(128);
        this.#size += 128;
      }
      d.ascii[code] = n;
    } else {
      d.next.set(c, n);
    }
    this.#size++;
    return n;
  }
};
var linear = (start) => {
  const nodes = [];
  for (let n = start; n.t !== "match"; n = n.next) {
    if (n.t === "split" || n.t === "neg")
      return void 0;
    nodes.push(n);
  }
  return nodes;
};
var testLinear = (nodes, chars, start, end) => {
  let ni = 0;
  let ci = start;
  let starNi = -1;
  let starCi = 0;
  while (ci < end) {
    const n = nodes[ni];
    if (n?.t === "star") {
      starNi = ni++;
      starCi = ci;
      continue;
    }
    const c = chars[ci];
    if (n && (n.t === "any" || n.t === "lit" && litMatch(n, c) || n.t === "class" && n.re.test(c))) {
      ni++;
      ci++;
      continue;
    }
    if (starNi === -1)
      return false;
    ni = starNi + 1;
    ci = ++starCi;
  }
  while (nodes[ni]?.t === "star")
    ni++;
  return ni === nodes.length;
};
var lengths = (items) => {
  let min = 0;
  let max = 0;
  for (const it of items) {
    const [lo, hi] = itemLengths(it);
    min += lo;
    max += hi;
  }
  return [min, max];
};
var itemLengths = (it) => {
  if (it.t === "star")
    return [0, Infinity];
  if (it.t !== "ext")
    return [1, 1];
  if (it.type === "!")
    return [0, Infinity];
  const alts = it.alts.map(lengths);
  const min = Math.min(...alts.map((a) => a[0]));
  const max = Math.max(...alts.map((a) => a[1]));
  const loop = max === 0 ? 0 : Infinity;
  return it.type === "@" ? [min, max] : it.type === "?" ? [0, max] : it.type === "*" ? [0, loop] : [min, loop];
};
var hasAffix = (lits, chars, start) => {
  for (let j = 0; j < lits.length; j++) {
    if (!litMatch(lits[j], chars[start + j]))
      return false;
  }
  return true;
};
var slashOrSurrogate = /[/\ud800-\udfff]/;
var surrogate = /[\ud800-\udfff]/;
var codePoints = (s) => surrogate.test(s) ? [...s] : s;
var noSlash = (s) => {
  if (s.includes("/")) {
    throw new Error("can only match a single path portion, got: " + s);
  }
};
var Matcher = class {
  pattern;
  options;
  #start;
  // the number of node ids
  #size;
  #marks;
  // the Sim for strings that are only `.` or `..`
  #dotsSim;
  // the string to compare, if the pattern has no magic. With
  // `nocase:true`, the RegExp that folds case is made when it is
  // first used.
  #literal;
  #literalFold = false;
  #literalRe;
  // the nodes between the prefix and suffix, if the graph is a
  // single chain
  #linear;
  // the linear nodes are only `*` and `?`, so the length bounds and
  // the prefix and suffix decide the match
  #wild = false;
  // the least and most chars that a match can have
  #min = 0;
  #max = Infinity;
  // the literals that a match must start and end with. Each one
  // matches exactly one char, and they are distinct items in the
  // pattern, so a string that does not have them can not match.
  #prefix = [];
  #suffix = [];
  // the prefix and suffix as strings, if they do not fold case
  #prefixStr;
  #suffixStr;
  // there is a prefix or suffix to check
  #affix = false;
  #dfa;
  #form;
  constructor(pattern, options = {}) {
    if (pattern.includes("/")) {
      throw new Error("can only match a single path portion, got pattern: " + pattern);
    }
    this.pattern = pattern;
    this.options = options;
    const { nocase = false, noext = false, normalize: n } = options;
    this.#form = n === true ? "NFC" : n || void 0;
    const literal2 = /^[?*+@]\(\)$/.test(pattern);
    const toks = tokenize(pattern, nocase, noext || literal2, this.#form, options.rangeMark);
    let [items] = build(toks, pair(toks), 0, toks.length, true);
    if (this.#form)
      items = normalize(items, this.#form);
    const [start, size] = compile(items, nocase);
    this.#start = start;
    this.#size = size;
    if (items.every((it) => it.t === "lit")) {
      this.#literal = items.map((it) => it.ch).join("");
      this.#literalFold = nocase;
    } else {
      const lit2 = (it) => it.t !== "lit" ? void 0 : nocase ? { ch: it.ch, re: foldRe(it.ch) } : { ch: it.ch };
      for (const it of items) {
        const l = lit2(it);
        if (!l)
          break;
        this.#prefix.push(l);
      }
      for (let j = items.length - 1; j >= 0; j--) {
        const l = lit2(items[j]);
        if (!l)
          break;
        this.#suffix.unshift(l);
      }
      this.#affix = !!(this.#prefix.length || this.#suffix.length);
      if (!nocase) {
        this.#prefixStr = this.#prefix.map((l) => l.ch).join("");
        this.#suffixStr = this.#suffix.map((l) => l.ch).join("");
      }
      this.#linear = linear(this.#start)?.slice(this.#prefix.length, -this.#suffix.length || void 0);
      this.#wild = !!this.#linear?.every((n2) => n2.t === "star" || n2.t === "any");
      const [min, max] = lengths(items);
      this.#min = min;
      this.#max = max;
    }
  }
  test(s) {
    if (this.#form) {
      noSlash(s);
      return this.#test(s.normalize(this.#form));
    }
    if (slashOrSurrogate.test(s)) {
      noSlash(s);
      return this.#test(s, [...s]);
    }
    return this.#test(s, s);
  }
  /**
   * The same as {@link Matcher#test}, but the string is not checked
   * for `/` chars, so the result for a string that has one is not
   * defined. Only use it for a string that is known to be one path
   * portion, such as a part of a path that was split on `/`. It can
   * be faster, because some patterns do not need to look at each char
   * of the string.
   */
  testUnchecked(s) {
    return this.#test(this.#form ? s.normalize(this.#form) : s);
  }
  // Test a string that has no `/`. `chars` indexes it by code point.
  // If it is not given, it is only found if a step needs it.
  #test(s, chars) {
    if (this.#literal !== void 0) {
      return this.#literalFold ? (this.#literalRe ??= newFoldRe(this.#literal)).test(s) : s === this.#literal;
    }
    const min = this.#min;
    const max = this.#max;
    if (chars === void 0) {
      const most = s.length;
      const least = most + 1 >> 1;
      if (most < min || least > max)
        return false;
      if (least < min || most > max)
        chars = codePoints(s);
    }
    if (chars !== void 0 && (chars.length < min || chars.length > max)) {
      return false;
    }
    const prefix2 = this.#prefix.length;
    if (this.#affix) {
      if (this.#prefixStr !== void 0 && this.#suffixStr !== void 0) {
        if (!s.startsWith(this.#prefixStr) || !s.endsWith(this.#suffixStr)) {
          return false;
        }
      } else {
        chars ??= codePoints(s);
        const end = chars.length - this.#suffix.length;
        if (!hasAffix(this.#prefix, chars, 0) || !hasAffix(this.#suffix, chars, end)) {
          return false;
        }
      }
    }
    const dotStart = !this.options.dot && s.startsWith(".");
    if (this.#linear) {
      if (s === "." || s === "..")
        return false;
      if (dotStart && !prefix2)
        return false;
      if (this.#wild)
        return true;
      chars ??= codePoints(s);
      const end = chars.length - this.#suffix.length;
      return testLinear(this.#linear, chars, prefix2, end);
    }
    chars ??= codePoints(s);
    if (s === "." || s === "..") {
      this.#marks ??= marks(this.#size);
      const sim = this.#dotsSim ??= new Sim(true, false, this.#marks);
      const start = sim.state();
      sim.add(start, this.#start, 0, true);
      let state = sim.done(start);
      for (let i = 0; i < chars.length; i++) {
        state = sim.step(state, chars[i], i, true);
      }
      return state.match;
    }
    this.#marks ??= marks(this.#size);
    const dfa = this.#dfa ??= new Dfa(this.#start, this.#marks);
    let d = dfa.start(dotStart);
    const str = chars === s;
    for (let i = 0; i < chars.length; i++) {
      if (d.dead)
        return false;
      const code = str ? s.charCodeAt(i) : chars[i].charCodeAt(0);
      d = d.ascii?.[code] ?? dfa.next(d, chars[i]);
    }
    return d.match;
  }
  /** a readable listing of the state machine */
  toString() {
    return show(this.#start);
  }
};

// node_modules/minimatch/dist/esm/assert-valid-pattern.js
var MAX_PATTERN_LENGTH = 1024 * 64;
var assertValidPattern = (pattern) => {
  if (typeof pattern !== "string") {
    throw new TypeError("invalid pattern");
  }
  if (pattern.length > MAX_PATTERN_LENGTH) {
    throw new TypeError("pattern is too long");
  }
};

// node_modules/minimatch/dist/esm/escape.js
var escape = (s, { windowsPathsNoEscape = false, magicalBraces = false } = {}) => {
  const e = magicalBraces ? windowsPathsNoEscape ? s.replace(/[?*()[\]{}]/g, "[$&]") : s.replace(/[?*()[\]\\{}]/g, "\\$&") : windowsPathsNoEscape ? s.replace(/[?*()[\]]/g, "[$&]") : s.replace(/[?*()[\]\\]/g, "\\$&");
  const c = e.charAt(0);
  if (c === "#") {
    return (windowsPathsNoEscape ? "[#]" : "\\#") + e.slice(1);
  }
  if (c === "!") {
    return (windowsPathsNoEscape ? "@(!)" : "\\!") + e.slice(1);
  }
  return e;
};

// node_modules/minimatch/dist/esm/unescape.js
var unescape = (s, { windowsPathsNoEscape = false, magicalBraces = true } = {}) => {
  if (windowsPathsNoEscape && s.startsWith("@(!)")) {
    return "!" + unescape(s.slice(4), { windowsPathsNoEscape, magicalBraces });
  }
  if (magicalBraces) {
    return windowsPathsNoEscape ? s.replace(/\[([^/\\])\]/g, "$1") : s.replace(/\\.|\[([^/\\])\]/g, (match2, value) => value ?? match2).replace(/\\([^/])/g, "$1");
  }
  return windowsPathsNoEscape ? s.replace(/\[([^/\\{}])\]/g, "$1") : s.replace(/\\.|\[([^/\\{}])\]/g, (match2, value) => value ?? match2).replace(/\\([^/{}])/g, "$1");
};

// node_modules/minimatch/dist/esm/index.js
var DEFAULT_BRACE_EXPAND_MAX = 1e5;
var DEFAULT_GLOB_STAR_RECURSION_MAX = 200;
var limit = (v) => Number.isFinite(v) ? v : void 0;
var AWE_KEY = "allowWindowsEscape";
var minimatch = (p, pattern, options) => {
  assertValidPattern(pattern);
  if (!options?.nocomment && pattern.charAt(0) === "#") {
    return false;
  }
  return cachedMinimatch(pattern, options).match(p);
};
var cache = /* @__PURE__ */ new Map();
var oldCache = /* @__PURE__ */ new Map();
var cacheSize = 0;
var cacheTotalWeight = 0;
var cacheMax = 256;
var cacheMaxWeight = 1 << 15;
var cacheMaxEntryWeight = 1 << 12;
var cacheWeight = (mm) => {
  let w = mm.pattern.length;
  for (const s of mm.globSet) {
    w += s.length + 1;
    if (w > cacheMaxEntryWeight)
      break;
  }
  return w;
};
var tri = (v) => v === void 0 ? 0 : v ? 2 : 1;
var booleanWeights = new Map(Object.keys({
  nobrace: 0,
  nocomment: 0,
  nonegate: 0,
  noglobstar: 0,
  noext: 0,
  nonull: 0,
  partial: 0,
  dot: 0,
  nocase: 0,
  nocaseMagicOnly: 0,
  magicalBraces: 0,
  matchBase: 0,
  flipNegate: 0,
  preserveMultipleSlashes: 0,
  windowsNoMagicRoot: 0
}).map((k, i) => [k, 24 * 3 ** i]));
var jsonKey = (o) => JSON.stringify(copyOptions(o), (_, v) => typeof v === "string" ? "s" + v : typeof v === "number" && !Number.isFinite(v) ? "n" + v : v);
var optionsKey = (o) => {
  let n = 0;
  let wpe = false;
  for (const k in o) {
    const v = o[k];
    switch (k) {
      // the same test as the Minimatch constructor
      case "windowsPathsNoEscape":
        if (v)
          wpe = true;
        break;
      case AWE_KEY:
        if (v === false)
          wpe = true;
        break;
      case "platform": {
        const p = v || defaultPlatform;
        if (p === defaultPlatform)
          break;
        if (p === "darwin")
          n += 3;
        else if (p === "win32")
          n += 6;
        else if (p === "linux")
          n += 9;
        else
          return jsonKey(o);
        break;
      }
      case "optimizationLevel":
        if (v === void 0)
          break;
        n += v >= 2 ? 1 : v >= 1 ? 0 : 2;
        break;
      // the same test as Minimatch: only a finite number is a limit
      case "braceExpandMax":
        if ((limit(v) ?? DEFAULT_BRACE_EXPAND_MAX) !== DEFAULT_BRACE_EXPAND_MAX) {
          return jsonKey(o);
        }
        break;
      case "maxGlobstarRecursion":
        if ((limit(v) ?? DEFAULT_GLOB_STAR_RECURSION_MAX) !== DEFAULT_GLOB_STAR_RECURSION_MAX) {
          return jsonKey(o);
        }
        break;
      case "normalize":
        if (v !== void 0)
          return jsonKey(o);
        break;
      default:
        n += (booleanWeights.get(k) ?? 0) * tri(v);
    }
  }
  return wpe ? n + 12 : n;
};
var copyOptions = (o) => {
  const copy = /* @__PURE__ */ Object.create(null);
  for (const k in o)
    copy[k] = o[k];
  return copy;
};
var noOptions = {};
var cachedMinimatch = (pattern, options) => {
  options ||= noOptions;
  const key = optionsKey(options);
  let mm = cache.get(key)?.get(pattern);
  if (mm)
    return mm;
  mm = oldCache.get(key)?.get(pattern) ?? new Minimatch(pattern, copyOptions(options));
  const weight = cacheWeight(mm);
  if (weight > cacheMaxEntryWeight)
    return mm;
  if (cacheSize >= cacheMax || cacheTotalWeight + weight > cacheMaxWeight) {
    oldCache = cache;
    cache = /* @__PURE__ */ new Map();
    cacheSize = 0;
    cacheTotalWeight = 0;
  }
  let byPattern = cache.get(key);
  if (!byPattern)
    cache.set(key, byPattern = /* @__PURE__ */ new Map());
  byPattern.set(pattern, mm);
  cacheSize++;
  cacheTotalWeight += weight;
  return mm;
};
var defaultPlatform = typeof process === "object" && process ? process.env?.__MINIMATCH_TESTING_PLATFORM__ || process.platform : "posix";
var path = {
  win32: { sep: "\\" },
  posix: { sep: "/" }
};
var sep = defaultPlatform === "win32" ? path.win32.sep : path.posix.sep;
minimatch.sep = sep;
var GLOBSTAR = /* @__PURE__ */ Symbol("globstar **");
minimatch.GLOBSTAR = GLOBSTAR;
var filter = (pattern, options) => {
  let mm;
  return (p) => (mm ??= cachedMinimatch(pattern, options)).match(p);
};
minimatch.filter = filter;
var ext = (a, b = {}) => Object.assign({}, a, b);
var defaults = (def) => {
  if (!def || typeof def !== "object" || !Object.keys(def).length) {
    return minimatch;
  }
  const orig = minimatch;
  const m = (p, pattern, options = {}) => orig(p, pattern, ext(def, options));
  return Object.assign(m, {
    Minimatch: class Minimatch extends orig.Minimatch {
      constructor(pattern, options = {}) {
        super(pattern, ext(def, options));
      }
      static defaults(options) {
        return orig.defaults(ext(def, options)).Minimatch;
      }
    },
    unescape: (s, options = {}) => orig.unescape(s, ext(def, options)),
    escape: (s, options = {}) => orig.escape(s, ext(def, options)),
    filter: (pattern, options = {}) => orig.filter(pattern, ext(def, options)),
    defaults: (options) => orig.defaults(ext(def, options)),
    braceExpand: (pattern, options = {}) => orig.braceExpand(pattern, ext(def, options)),
    match: (list, pattern, options = {}) => orig.match(list, pattern, ext(def, options)),
    sep: orig.sep,
    GLOBSTAR
  });
};
minimatch.defaults = defaults;
var braceExpand = (pattern, options = {}) => {
  assertValidPattern(pattern);
  if (options.nobrace || !/\{(?:(?!\{).)*\}/.test(pattern)) {
    return [pattern];
  }
  let p = pattern.replace(/\\\\/g, "\\\\\\\\");
  if (options.windowsPathsNoEscape || options[AWE_KEY] === false) {
    p = p.replace(/\[([{}])\]/g, "[\\$1]");
  }
  return expand(p, { max: limit(options.braceExpandMax) });
};
minimatch.braceExpand = braceExpand;
var RANGE_MIN = 100;
var rangeRe = /(?<![\\$])\{(-?\d+)\.\.(-?\d+)\}/g;
var inRepeatOrNegExt = (portion, mark) => {
  const stack = [];
  for (let i = 0; i < portion.length; i++) {
    const c = portion.charAt(i);
    if (c === "\\") {
      i++;
    } else if (c === mark) {
      if (stack.some((t) => t !== "@" && t !== "?"))
        return true;
    } else if (portion.charAt(i + 1) === "(" && "!?+*@".includes(c)) {
      stack.push(c);
      i++;
    } else if (c === ")") {
      stack.pop();
    }
  }
  return false;
};
var match = (list, pattern, options = {}) => {
  const mm = new Minimatch(pattern, options);
  list = list.filter((f) => mm.match(f));
  if (mm.options.nonull && !list.length) {
    list.push(pattern);
  }
  return list;
};
minimatch.match = match;
var globMagic = /[?*]|[+@!]\(.*?\)|\[|\]/;
var classEnd = (pattern, start) => {
  let i = start + 1;
  if (pattern.charAt(i) === "!" || pattern.charAt(i) === "^")
    i++;
  let sawStart = false;
  for (; i < pattern.length; i++) {
    const c = pattern.charAt(i);
    if (c === "]" && sawStart)
      return i;
    sawStart = true;
    if (c === "\\")
      i++;
  }
  return -1;
};
var literal = (pattern, noext) => {
  if (!noext && (pattern === "+()" || pattern === "@()"))
    return pattern;
  let lit2 = "";
  for (let i = 0; i < pattern.length; i++) {
    const c = pattern.charAt(i);
    if (c === "\\") {
      lit2 += pattern.charAt(++i) || c;
    } else if (c === "*" || c === "?") {
      return void 0;
    } else if (c === "[") {
      const close = classEnd(pattern, i);
      if (close === -1) {
        lit2 += c;
        continue;
      }
      let body = pattern.slice(i + 1, close);
      if (body.startsWith("\\"))
        body = body.slice(1);
      if ([...body].length !== 1 || "!^".includes(pattern.charAt(i + 1))) {
        return void 0;
      }
      lit2 += body;
      i = close;
    } else if (!noext && "+@!".includes(c) && pattern.charAt(i + 1) === "(" && pattern.includes(")", i + 2)) {
      return void 0;
    } else {
      lit2 += c;
    }
  }
  return lit2;
};
var MAX_EXTGLOBS = 256;
var extglobCount = (pattern) => {
  let n = 0;
  for (let i = 0; i < pattern.length - 1; i++) {
    const c = pattern.charAt(i);
    if (c === "\\") {
      i++;
    } else if ("+@!?*".includes(c) && pattern.charAt(i + 1) === "(") {
      n++;
      i++;
    }
  }
  return n;
};
var assertValidExtglobs = (pattern) => {
  if (extglobCount(pattern) > MAX_EXTGLOBS) {
    throw new TypeError("pattern has too many extglobs");
  }
};
var extSafe = (pattern) => {
  if (/^[?*+@]\(\)$/.test(pattern) || pattern.includes("[:"))
    return false;
  let depth = 0;
  for (let i = 0; i < pattern.length; i++) {
    const c = pattern.charAt(i);
    if (c === "\\") {
      if (++i === pattern.length)
        return false;
    } else if (c === "[") {
      const close = classEnd(pattern, i);
      if (close === -1)
        return false;
      i = close;
    } else if ("+@!?*".includes(c) && pattern.charAt(i + 1) === "(") {
      depth++;
      i++;
    } else if (c === ")") {
      if (!depth--)
        return false;
    } else if (c === "|" && !depth) {
      return false;
    }
  }
  return !depth;
};
var lastSplit;
var lastChecked;
var portionMatch = (p, f) => typeof p === "string" ? f === p : f !== "" && p.testUnchecked(f);
var endIndex = (p, last, lastStart, prev, prevStart) => portionMatch(p, last) ? lastStart : prev !== void 0 && portionMatch(p, prev) ? prevStart : -1;
var isDots = (p) => p === "." || p === "..";
var isDrive = (p) => typeof p === "string" && /^[a-z]:$/i.test(p);
var isLongUNC = (p) => typeof p === "string" && /^unc$/i.test(p);
var uncHost = (p) => {
  if (p[0] !== "" || p[1] !== "")
    return -1;
  const h = p[2] !== "?" ? 2 : isLongUNC(p[3]) ? 4 : -1;
  const host = p[h];
  const share = p[h + 1];
  return h !== -1 && host !== void 0 && host !== "" && host !== GLOBSTAR && share !== void 0 && share !== "" && share !== GLOBSTAR ? h : -1;
};
var walkable = (p, dot) => !isDots(p) && (dot || !p.startsWith("."));
var dotPortion = (f, start, end, dot, sep4) => {
  for (let k = start; k < end; ) {
    if (f.charCodeAt(k) === 46) {
      if (!dot)
        return true;
      const n = f.charCodeAt(k + 1) === 46 ? k + 2 : k + 1;
      if (n >= end || isSep(f.charCodeAt(n), sep4))
        return true;
    }
    const s = nextSep(f, k, sep4);
    if (s === -1)
      return false;
    k = s + 1;
    while (k < end && isSep(f.charCodeAt(k), sep4))
      k++;
  }
  return false;
};
var isSep = (c, sep4) => sep4 === "/" ? c === 47 : sep4 === "\\" ? c === 92 : c === 47 || c === 92;
var nextSep = (f, from, sep4) => {
  if (sep4 !== "both")
    return f.indexOf(sep4, from);
  const s = f.indexOf("/", from);
  const b = f.indexOf("\\", from);
  return s === -1 ? b : b === -1 ? s : Math.min(s, b);
};
var lastSep = (f, from, sep4) => sep4 !== "both" ? f.lastIndexOf(sep4, from) : Math.max(f.lastIndexOf("/", from), f.lastIndexOf("\\", from));
var PENDING = {};
var Minimatch = class {
  options;
  set;
  pattern;
  windowsPathsNoEscape;
  nonegate;
  negate;
  comment;
  empty;
  preserveMultipleSlashes;
  partial;
  globSet;
  globParts;
  nocase;
  isWindows;
  platform;
  windowsNoMagicRoot;
  maxGlobstarRecursion;
  // the path can be checked against the last portion, and the string
  // portions, of each row before it is split. See #canMatch.
  #endCheck;
  #literalCheck;
  // level 2 resolves `.` and `..` portions in the path
  #level2;
  // the unicode normalization form, if any
  #form;
  // the string portions of each row in the set
  #literals = [];
  // the rows that #canMatch can match without splitting the path
  #shapes = [];
  // the rows whose last portion can be checked against the path's
  #endRows = [];
  // brace expansion can make the same portion in many rows, so they
  // share one Matcher, and the states that it caches
  #matchers = /* @__PURE__ */ new Map();
  // parse() returns PENDING in place of a Matcher
  #pending = false;
  // the char that marks numeric ranges in globSet, if any
  #rangeMark;
  // the GlobstarParts of each pattern row, by start index and partial
  #globstarParts = /* @__PURE__ */ new WeakMap();
  constructor(pattern, options = {}) {
    assertValidPattern(pattern);
    options = options || {};
    this.options = options;
    this.maxGlobstarRecursion = limit(options.maxGlobstarRecursion) ?? DEFAULT_GLOB_STAR_RECURSION_MAX;
    this.pattern = pattern;
    this.platform = options.platform || defaultPlatform;
    this.isWindows = this.platform === "win32";
    this.windowsPathsNoEscape = !!options.windowsPathsNoEscape || options[AWE_KEY] === false;
    if (this.windowsPathsNoEscape) {
      this.pattern = this.pattern.replace(/\\/g, "/");
    }
    this.preserveMultipleSlashes = !!options.preserveMultipleSlashes;
    this.negate = false;
    this.nonegate = !!options.nonegate;
    this.comment = false;
    this.empty = false;
    this.partial = !!options.partial;
    this.nocase = !!this.options.nocase;
    this.windowsNoMagicRoot = options.windowsNoMagicRoot !== void 0 ? options.windowsNoMagicRoot : !!(this.isWindows && this.nocase);
    this.globSet = [];
    this.globParts = [];
    this.set = [];
    this.#endCheck = !this.preserveMultipleSlashes;
    this.#level2 = (options.optimizationLevel ?? 1) >= 2;
    const n = options.normalize;
    this.#form = n === true ? "NFC" : n || void 0;
    this.make();
    const drives = this.set.map((row) => this.#rootIndex(row));
    this.#endRows = this.set.map((row, r) => this.#endCheck && row.length - 1 > drives[r]);
    this.#literals = this.set.map((row, r) => {
      const end = this.#endRows[r] ? row.length - 1 : row.length;
      const lits = row.slice(drives[r] + 1, end).filter((p) => typeof p === "string" && !!p);
      return [...new Set(lits)];
    });
    this.#literalCheck = this.#literals.some((l) => l.length);
    this.#shapes = this.set.map((row, r) => {
      const [p0, p1, p2] = row;
      if (this.#endRows[r] && row.length === 2) {
        if (p0 === GLOBSTAR && p1 !== GLOBSTAR)
          return "tail";
      }
      if (this.#endRows[r] && options.matchBase && row.length === 1 && p0 !== GLOBSTAR && p0 !== "") {
        return "base";
      }
      if (!this.#endCheck || drives[r] !== -1)
        return void 0;
      if (row.length === 3 && p0 === GLOBSTAR && p2 === GLOBSTAR && p1 !== GLOBSTAR && p1 !== "" && // the portion between is only matched below this limit
      this.maxGlobstarRecursion > 0) {
        return "mid";
      }
      if (row.length === 2 && p1 === GLOBSTAR && p0 !== GLOBSTAR && p0 !== "") {
        return "head";
      }
      return void 0;
    });
  }
  // a string portion of a pattern, normalized if the option is set
  #norm(p) {
    return this.#form ? p.normalize(this.#form) : p;
  }
  // On Windows, the index of the last root portion of a row, as
  // #matchRow finds it: 0 for `c:/...`, 3 for `//?/c:/...` and
  // `//host/share/...`, and 5 for `//?/UNC/host/share/...`. Otherwise
  // -1.
  #rootIndex(row) {
    if (!this.isWindows)
      return -1;
    if (isDrive(row[0]))
      return 0;
    const uncDrive = row[0] === "" && row[1] === "" && row[2] === "?" && isDrive(row[3]);
    if (uncDrive)
      return 3;
    const h = uncHost(row);
    return h === -1 ? -1 : h + 1;
  }
  hasMagic() {
    if (this.options.magicalBraces && this.set.length > 1) {
      return true;
    }
    for (const pattern of this.set) {
      for (const part of pattern) {
        if (typeof part !== "string")
          return true;
      }
    }
    return false;
  }
  make() {
    const pattern = this.pattern;
    const options = this.options;
    if (!options.nocomment && pattern.charAt(0) === "#") {
      this.comment = true;
      return;
    }
    if (!pattern) {
      this.empty = true;
      return;
    }
    this.parseNegate();
    this.globSet = [...new Set(this.#expandBraces())];
    const rawGlobParts = this.globSet.map((s) => this.#slashSplit(s));
    this.globParts = this.preprocess(rawGlobParts);
    this.#pending = true;
    let set = this.globParts.map((s, _, __) => {
      if (this.isWindows && this.windowsNoMagicRoot) {
        const n = s[2] === "?" && isLongUNC(s[3]) ? 6 : 4;
        const isUNC = s[0] === "" && s[1] === "" && (s[2] === "?" || !globMagic.test(s[2])) && s.slice(3, n).every((p) => !globMagic.test(p));
        const isDrive2 = /^[a-z]:/i.test(s[0]);
        if (isUNC) {
          return [
            ...s.slice(0, n).map((p) => this.#norm(p)),
            ...s.slice(n).map((ss) => this.parse(ss))
          ];
        } else if (isDrive2) {
          return [
            this.#norm(s[0]),
            ...s.slice(1).map((ss) => this.parse(ss))
          ];
        }
      }
      return s.map((ss) => this.parse(ss));
    });
    this.set = set.filter((s) => s.indexOf(false) === -1);
    if (this.isWindows) {
      for (let i = 0; i < this.set.length; i++) {
        const p = this.set[i];
        if (p[0] === "" && p[1] === "" && this.globParts[i][2] === "?" && (isDrive(p[3]) || isLongUNC(this.globParts[i][3]))) {
          if (isLongUNC(this.globParts[i][3]))
            p[3] = "UNC";
          p[2] = "?";
        }
      }
    }
    if (!options.noext)
      this.mergeRows();
    this.#pending = false;
    this.set.forEach((row, i) => {
      for (let k = 0; k < row.length; k++) {
        if (row[k] === PENDING) {
          row[k] = this.parse(this.globParts[i][k]);
        }
      }
    });
  }
  // Merge rows that only differ in one portion, where each of them
  // is a Matcher, into one row that matches any of them with
  // `@(a|b|...)`. Then a path is only walked once for all of them,
  // for example with `**/*.{js,ts}`.
  mergeRows() {
    let merged = true;
    while (merged) {
      merged = false;
      if (this.set.length < 2)
        return;
      let keys = this.#mergeKeys();
      const len = Math.max(0, ...this.set.map((r) => r.length));
      for (let k = 0; k < len; k++) {
        const groups = /* @__PURE__ */ new Map();
        const R = this.set.length + 1;
        this.set.forEach((row, i) => {
          if (!(row[k] instanceof Matcher || row[k] === PENDING) || !extSafe(this.globParts[i][k])) {
            return;
          }
          const { pre, suf } = keys[i];
          const key = pre[k] * R + suf[k + 1];
          const g = groups.get(key);
          if (g)
            g.push(i);
          else
            groups.set(key, [i]);
        });
        const drop = /* @__PURE__ */ new Set();
        for (const g of groups.values()) {
          if (g.length < 2)
            continue;
          const [first, ...rest] = g;
          const alts = g.map((i) => this.globParts[i][k]);
          const glob = `@(${alts.join("|")})`;
          if (extglobCount(glob) > MAX_EXTGLOBS)
            continue;
          this.globParts[first][k] = glob;
          this.set[first][k] = this.parse(glob);
          for (const i of rest)
            drop.add(i);
        }
        if (drop.size) {
          merged = true;
          this.set = this.set.filter((_, i) => !drop.has(i));
          this.globParts = this.globParts.filter((_, i) => !drop.has(i));
          if (this.set.length < 2)
            return;
          keys = this.#mergeKeys();
        }
      }
    }
  }
  // For each row, number ids for its prefixes and suffixes, such that
  // pre[k] identifies parts[0..k) and suf[k] identifies parts[k..n).
  // Two rows are the same other than at portion k exactly when they
  // have the same pre[k] and suf[k + 1]. This is linear in the size of
  // the rows, where joining the whole row for every k was quadratic.
  #mergeKeys() {
    const partIds = /* @__PURE__ */ new Map();
    const ids = this.globParts.map((parts) => parts.map((s) => {
      let id = partIds.get(s);
      if (id === void 0)
        partIds.set(s, id = partIds.size);
      return id;
    }));
    const P = partIds.size;
    const len = Math.max(0, ...ids.map((r) => r.length));
    const keys = ids.map((r) => ({
      pre: [0],
      suf: new Array(r.length + 1).fill(0)
    }));
    for (let k = 0; k < len; k++) {
      const m = /* @__PURE__ */ new Map();
      ids.forEach((r, i) => {
        if (k >= r.length)
          return;
        const { pre } = keys[i];
        const key = pre[k] * P + r[k];
        let id = m.get(key);
        if (id === void 0)
          m.set(key, id = m.size + 1);
        pre.push(id);
      });
    }
    for (let k = len - 1; k >= 0; k--) {
      const m = /* @__PURE__ */ new Map();
      ids.forEach((r, i) => {
        if (k >= r.length)
          return;
        const { suf } = keys[i];
        const key = suf[k + 1] * P + r[k];
        let id = m.get(key);
        if (id === void 0)
          m.set(key, id = m.size + 1);
        suf[k] = id;
      });
    }
    return keys;
  }
  // various transforms to equivalent pattern sets that are
  // faster to process in a filesystem walk.  The goal is to
  // eliminate what we can, and push all ** patterns as far
  // to the right as possible, even if it increases the number
  // of patterns that we have to process.
  preprocess(globParts) {
    if (this.options.noglobstar) {
      for (const partset of globParts) {
        for (let j = 0; j < partset.length; j++) {
          if (partset[j] === "**") {
            partset[j] = "*";
          }
        }
      }
    }
    const { optimizationLevel = 1 } = this.options;
    if (optimizationLevel >= 2) {
      globParts = this.firstPhasePreProcess(globParts);
      globParts = this.secondPhasePreProcess(globParts);
    } else if (optimizationLevel >= 1) {
      globParts = this.levelOneOptimize(globParts);
    } else {
      globParts = this.adjascentGlobstarOptimize(globParts);
    }
    return globParts;
  }
  // just get rid of adjascent ** portions
  adjascentGlobstarOptimize(globParts) {
    return globParts.map((parts) => {
      let gs = -1;
      while (-1 !== (gs = parts.indexOf("**", gs + 1))) {
        let i = gs;
        while (parts[i + 1] === "**") {
          i++;
        }
        if (i !== gs) {
          parts.splice(gs, i - gs);
        }
      }
      return parts;
    });
  }
  // get rid of adjascent ** and resolve .. portions
  levelOneOptimize(globParts) {
    return globParts.map((parts) => {
      const root = this.#rootIndex(parts) + 1;
      parts = parts.reduce((set, part) => {
        const prev = set[set.length - 1];
        if (part === "**" && prev === "**") {
          return set;
        }
        if (part === "..") {
          if (set.length > root && prev && prev !== ".." && prev !== "." && prev !== "**") {
            set.pop();
            return set;
          }
        }
        set.push(part);
        return set;
      }, []);
      return parts.length === 0 ? [""] : parts;
    });
  }
  // Check the path against each row before it is split. 'no' if no
  // row can match, so it does not need to be split. 'yes' if a row of
  // `**` and one more portion matches. 'maybe' if it must be split to
  // know. None of this applies with partial, where the path can end
  // before the row does.
  //
  // On Windows, `\` is a separator in the path too, and the portions of
  // a row up to its drive letter or UNC share are not checked (see
  // #rootIndex).
  //
  // Each string portion of a row must be a portion of the path, so the
  // path must contain it. Level 2 can only take portions out of the
  // path, so this is still true then.
  //
  // The last portion of a row must match the last portion of the path,
  // or the one before a trailing `/` (as a/* and a/**/* match a/b/).
  // This does not apply to rows that end in **, rows that end in a
  // root, or preserveMultipleSlashes (which can leave more
  // than one '' at the end). At level 2, it does not apply if that
  // portion is `.` or `..`, which can be
  // resolved away. Level 2 only takes other portions out of the
  // middle of the path.
  //
  // A row of `**/x` then matches if the ** can walk the portions
  // before the one that x matches, the same as #matchGlobstar. At
  // level 2, this is only known if none of them are `.` or `..`, so
  // that the path does not change when it is resolved.
  #canMatch(f) {
    const sep4 = !this.isWindows || !f.includes("\\") ? "/" : f.includes("/") ? "both" : "\\";
    let ends = this.#endCheck ? 0 : -1;
    let last = "";
    let lastStart = 0;
    let prev;
    let prevStart = 0;
    const dot = !!this.options.dot;
    ROWS: for (let r = 0; r < this.set.length; r++) {
      const row = this.set[r];
      const p = row[row.length - 1];
      let end = ends !== -1 && this.#endRows[r] && p !== GLOBSTAR;
      if (end && ends === 0) {
        const i = lastSep(f, f.length, sep4);
        lastStart = i + 1;
        last = f.slice(lastStart);
        if (last === "" && i >= 0) {
          let j = i;
          while (j > 0 && isSep(f.charCodeAt(j - 1), sep4))
            j--;
          prevStart = j === 0 ? 0 : lastSep(f, j - 1, sep4) + 1;
          prev = f.slice(prevStart, j);
        }
        const resolves = this.#level2 && (isDots(last) || last === "" && prev !== void 0 && isDots(prev));
        ends = resolves ? -1 : 1;
        end = !resolves;
      }
      let tailStart = -1;
      if (end && typeof p === "string") {
        tailStart = endIndex(p, last, lastStart, prev, prevStart);
        if (tailStart === -1)
          continue;
      }
      if (this.#literalCheck) {
        for (const l of this.#literals[r]) {
          if (!f.includes(l))
            continue ROWS;
        }
      }
      if (end && typeof p === "object") {
        tailStart = endIndex(p, last, lastStart, prev, prevStart);
        if (tailStart === -1)
          continue;
      }
      const shape = this.#shapes[r];
      if (shape === "base" && end)
        return "yes";
      if (shape === "tail" && end) {
        if (this.#level2 && dotPortion(f, 0, tailStart, true, sep4)) {
          return "maybe";
        }
        if (!dotPortion(f, 0, tailStart, dot, sep4))
          return "yes";
        continue;
      }
      if (shape === "mid" || shape === "head") {
        const m = this.#walk(f, row, shape === "head", dot, sep4);
        if (m !== "no")
          return m;
        continue;
      }
      return "maybe";
    }
    return "no";
  }
  // Match a row of a known shape against the split path, the same as
  // #matchGlobstar and #matchGlobStarBodySections do. None of these
  // rows have a drive letter, so they start at the first portion.
  #matchShape(file, row, shape) {
    const dot = !!this.options.dot;
    const n = file.length;
    if (shape === "head") {
      if (n < 2 || !portionMatch(row[0], file[0])) {
        return false;
      }
      for (let i = 1; i < n; i++)
        if (!walkable(file[i], dot))
          return false;
      return true;
    }
    const x = row[1];
    if (shape === "tail") {
      let t = n - 1;
      if (!portionMatch(x, file[t])) {
        if (file[t] !== "" || n === 1 || !portionMatch(x, file[--t])) {
          return false;
        }
      }
      for (let i = 0; i < t; i++)
        if (!walkable(file[i], dot))
          return false;
      return true;
    }
    for (let k = 0; k < n; k++) {
      if (portionMatch(x, file[k]) && k + 1 < n) {
        let i = k + 1;
        while (i < n && walkable(file[i], dot))
          i++;
        if (i === n)
          return true;
      }
      if (!walkable(file[k], dot))
        return false;
    }
    return false;
  }
  // Match a row of `**/x/**` or `x/**` against the path, the same as
  // #matchGlobstar and #matchGlobStarBodySections do once it is split.
  // x must match a portion (the first one, for `x/**`), the ** before
  // it must be able to walk the portions before that one, and there
  // must be a portion after it, which the ** after it can walk. At
  // level 2, this is only known if no portion is `.` or `..`.
  #walk(f, row, head, dot, sep4) {
    if (this.#level2 && dotPortion(f, 0, f.length, true, sep4))
      return "maybe";
    const x = row[head ? 0 : 1];
    let s = 0;
    for (let e = nextSep(f, s, sep4); e !== -1; e = nextSep(f, s, sep4)) {
      let next = e + 1;
      while (next < f.length && isSep(f.charCodeAt(next), sep4))
        next++;
      const hit = typeof x === "string" ? e - s === x.length && f.startsWith(x, s) : e > s && x.testUnchecked(f.slice(s, e));
      if (hit && !dotPortion(f, next, f.length, dot, sep4))
        return "yes";
      if (head || dotPortion(f, s, next, dot, sep4))
        return "no";
      s = next;
    }
    return "no";
  }
  // the last split, if it was the same path with the same split
  // settings
  #cachedSplit(f) {
    const last = lastSplit;
    return last?.f === f && last.isWindows === this.isWindows && last.preserveMultipleSlashes === this.preserveMultipleSlashes && last.normalize === this.#form ? last : void 0;
  }
  // split a path for match(), and keep the parts for the next call
  #split(f) {
    const { isWindows, preserveMultipleSlashes } = this;
    let parts = this.#slashSplit(isWindows ? f.split("\\").join("/") : f);
    const normalize2 = this.#form;
    if (normalize2)
      parts = parts.map((p) => p.normalize(normalize2));
    lastSplit = {
      f,
      isWindows,
      preserveMultipleSlashes,
      normalize: normalize2,
      parts
    };
    return lastSplit;
  }
  // resolve `.` and `..` portions of a path, for level 2
  #levelTwoFileOptimize(file) {
    const parts = [...file];
    let didSomething = false;
    do {
      didSomething = false;
      if (!this.preserveMultipleSlashes) {
        for (let i = 1; i < parts.length - 1; i++) {
          const p = parts[i];
          if (i === 1 && p === "" && parts[0] === "")
            continue;
          if (p === "." || p === "") {
            didSomething = true;
            parts.splice(i, 1);
            i--;
          }
        }
        if (parts[0] === "." && parts.length === 2 && (parts[1] === "." || parts[1] === "")) {
          didSomething = true;
          parts.pop();
        }
      }
      const root = this.#rootIndex(parts) + 1;
      let dd = root;
      while (-1 !== (dd = parts.indexOf("..", dd + 1))) {
        const p = parts[dd - 1];
        if (p && p !== "." && p !== ".." && p !== "**") {
          didSomething = true;
          parts.splice(dd - 1, 2);
          dd = Math.max(dd - 2, root);
        }
      }
    } while (didSomething);
    return parts.length === 0 ? [""] : parts;
  }
  // First phase: single-pattern processing
  // <pre> is 1 or more portions
  // <rest> is 1 or more portions
  // <p> is any portion other than ., .., '', or **
  // <e> is . or ''
  //
  // **/.. is *brutal* for filesystem walking performance, because
  // it effectively resets the recursive walk each time it occurs,
  // and ** cannot be reduced out by a .. pattern part like a regexp
  // or most strings (other than .., ., and '') can be.
  //
  // <pre>/**/../<p>/<p>/<rest> -> {<pre>/../<p>/<p>/<rest>,<pre>/**/<p>/<p>/<rest>}
  // <pre>/<e>/<rest> -> <pre>/<rest>
  // <pre>/<p>/../<rest> -> <pre>/<rest>
  // **/**/<rest> -> **/<rest>
  //
  // **/*/<rest> -> */**/<rest> <== not valid because ** doesn't follow
  // this WOULD be allowed if ** did follow symlinks, or * didn't
  firstPhasePreProcess(globParts) {
    const braceExpandMax = limit(this.options.braceExpandMax) ?? DEFAULT_BRACE_EXPAND_MAX;
    let splitCells = 0;
    const maxSplitCells = 1e6;
    let didSomething = false;
    do {
      didSomething = false;
      for (let parts of globParts) {
        let gs = -1;
        while (-1 !== (gs = parts.indexOf("**", gs + 1))) {
          let gss = gs;
          while (parts[gss + 1] === "**") {
            gss++;
          }
          if (gss > gs) {
            parts.splice(gs + 1, gss - gs);
          }
          let next = parts[gs + 1];
          const p = parts[gs + 2];
          const p2 = parts[gs + 3];
          if (next !== "..")
            continue;
          if (!p || p === "." || p === ".." || !p2 || p2 === "." || p2 === "..") {
            continue;
          }
          const addedCells = parts.length - 1;
          if (globParts.length >= braceExpandMax || splitCells + addedCells > maxSplitCells) {
            throw new RangeError(`optimizationLevel 2: too many patterns from '**/..'`);
          }
          didSomething = true;
          parts.splice(gs, 1);
          const other = parts.slice(0);
          other[gs] = "**";
          splitCells += addedCells;
          globParts.push(other);
          gs--;
        }
        if (!this.preserveMultipleSlashes) {
          for (let i = 1; i < parts.length - 1; i++) {
            const p = parts[i];
            if (i === 1 && p === "" && parts[0] === "")
              continue;
            if (p === "." || p === "") {
              didSomething = true;
              parts.splice(i, 1);
              i--;
            }
          }
          if (parts[0] === "." && parts.length === 2 && (parts[1] === "." || parts[1] === "")) {
            didSomething = true;
            parts.pop();
          }
        }
        const root = this.#rootIndex(parts) + 1;
        let dd = root;
        while (-1 !== (dd = parts.indexOf("..", dd + 1))) {
          const p = parts[dd - 1];
          if (p && p !== "." && p !== ".." && p !== "**") {
            didSomething = true;
            const needDot = dd === 1 && parts[dd + 1] === "**";
            const splin = needDot ? ["."] : [];
            parts.splice(dd - 1, 2, ...splin);
            if (parts.length === 0)
              parts.push("");
            dd = Math.max(dd - 2, root);
          }
        }
      }
    } while (didSomething);
    return globParts;
  }
  // second phase: multi-pattern dedupes
  // {<pre>/<rest>,<pre>/<rest>} -> <pre>/<rest>
  // {<pre>/*/<rest>,<pre>/<p>/<rest>} -> <pre>/*/<rest>
  secondPhasePreProcess(globParts) {
    const keys = /* @__PURE__ */ new Set();
    const rows = globParts.filter((parts) => {
      const key = parts.join("/");
      if (keys.has(key))
        return false;
      keys.add(key);
      return true;
    });
    const stars = /* @__PURE__ */ new Map();
    for (const parts of rows) {
      const s = [];
      for (let i = 0; i < parts.length; i++) {
        if (parts[i] === "*")
          s.push(i);
      }
      if (s.length)
        stars.set(s.join(","), s);
    }
    if (!stars.size || rows.length * stars.size > 1e5)
      return rows;
    const { dot } = this.options;
    return rows.filter((parts) => {
      for (const s of stars.values()) {
        if (s[s.length - 1] >= parts.length)
          continue;
        const c = [...parts];
        let ok = true;
        let changed = false;
        for (const i of s) {
          const p = parts[i];
          if (p === "*")
            continue;
          if (!p || p === "**" || !dot && p.startsWith(".")) {
            ok = false;
            break;
          }
          c[i] = "*";
          changed = true;
        }
        if (ok && changed && keys.has(c.join("/")))
          return false;
      }
      return true;
    });
  }
  parseNegate() {
    if (this.nonegate)
      return;
    const pattern = this.pattern;
    let negate = false;
    let negateOffset = 0;
    for (let i = 0; i < pattern.length && pattern.charAt(i) === "!"; i++) {
      negate = !negate;
      negateOffset++;
    }
    if (negateOffset)
      this.pattern = pattern.slice(negateOffset);
    this.negate = negate;
  }
  // Match the parts of a path against one row of the set. `resolved`
  // is the parts after level 2 resolves `.` and `..` in them, or the
  // same parts below level 2. Set partial to true to test if, for
  // example, "/a/b" matches the start of "/*/b/*/d". Partial means, if
  // you run out of file before you run out of pattern, then that's
  // fine, as long as all the parts match.
  #matchRow(file, resolved, pattern, partial) {
    let fileStartIndex = 0;
    let patternStartIndex = 0;
    const fh = this.isWindows ? uncHost(resolved) : -1;
    const ph = fh === -1 ? -1 : uncHost(pattern);
    if (ph !== -1) {
      const host = pattern[ph];
      const share = pattern[ph + 1];
      if (typeof host !== "string" || typeof share !== "string") {
        fileStartIndex = fh;
        patternStartIndex = ph;
      } else if (resolved[fh].toLowerCase() === host.toLowerCase() && resolved[fh + 1].toLowerCase() === share.toLowerCase()) {
        fileStartIndex = fh + 2;
        patternStartIndex = ph + 2;
      }
    } else if (this.isWindows) {
      const fileDrive = typeof file[0] === "string" && /^[a-z]:$/i.test(file[0]);
      const fileUNC = !fileDrive && file[0] === "" && file[1] === "" && file[2] === "?" && /^[a-z]:$/i.test(file[3]);
      const patternDrive = typeof pattern[0] === "string" && /^[a-z]:$/i.test(pattern[0]);
      const patternUNC = !patternDrive && pattern[0] === "" && pattern[1] === "" && pattern[2] === "?" && typeof pattern[3] === "string" && /^[a-z]:$/i.test(pattern[3]);
      const fdi = fileUNC ? 3 : fileDrive ? 0 : void 0;
      const pdi = patternUNC ? 3 : patternDrive ? 0 : void 0;
      if (typeof fdi === "number" && typeof pdi === "number") {
        const [fd, pd] = [
          file[fdi],
          pattern[pdi]
        ];
        if (fd.toLowerCase() === pd.toLowerCase()) {
          patternStartIndex = pdi + 1;
          fileStartIndex = fdi + 1;
        }
      }
    }
    file = resolved;
    if (pattern.includes(GLOBSTAR)) {
      return this.#matchGlobstar(file, pattern, partial, fileStartIndex, patternStartIndex);
    }
    return this.#matchOne(file, pattern, partial, fileStartIndex, patternStartIndex);
  }
  #matchGlobstar(file, pattern, partial, fileIndex, patternIndex) {
    const { head, body, tail, segments } = this.#getGlobstarParts(pattern, partial, patternIndex);
    if (head.length) {
      const headEnd = fileIndex + head.length;
      if (!this.#matchOne(file, head, partial, fileIndex, 0, headEnd)) {
        return false;
      }
      fileIndex += head.length;
      patternIndex += head.length;
    }
    let fileTailMatch = 0;
    if (tail.length) {
      if (tail.length + fileIndex > file.length)
        return false;
      let tailStart = file.length - tail.length;
      if (this.#matchOne(file, tail, partial, tailStart, 0)) {
        fileTailMatch = tail.length;
      } else {
        if (file[file.length - 1] !== "" || fileIndex + tail.length === file.length) {
          return false;
        }
        tailStart--;
        if (!this.#matchOne(file, tail, partial, tailStart, 0)) {
          return false;
        }
        fileTailMatch = tail.length + 1;
      }
    }
    if (!body.length) {
      let sawSome = !!fileTailMatch;
      for (let i = fileIndex; i < file.length - fileTailMatch; i++) {
        const f = String(file[i]);
        sawSome = true;
        if (f === "." || f === ".." || !this.options.dot && f.startsWith(".")) {
          return false;
        }
      }
      return partial || sawSome;
    }
    return !!this.#matchGlobStarBodySections(file, segments, file.length - fileTailMatch, fileIndex, 0, partial, 0, !!fileTailMatch, new Array(segments.length).fill(-1));
  }
  // Split the pattern into head, tail, and middle of ** delimited
  // parts. The tail has to be at the end, and the others just have to
  // be found in order from the head. These only depend on the pattern
  // row, so they are kept for the next path.
  #getGlobstarParts(pattern, partial, patternIndex) {
    let byStart = this.#globstarParts.get(pattern);
    if (!byStart) {
      byStart = [];
      this.#globstarParts.set(pattern, byStart);
    }
    const key = patternIndex * 2 + (partial ? 1 : 0);
    const found = byStart[key];
    if (found)
      return found;
    const firstgs = pattern.indexOf(GLOBSTAR, patternIndex);
    const lastgs = pattern.lastIndexOf(GLOBSTAR);
    const head = pattern.slice(patternIndex, firstgs);
    const body = pattern.slice(firstgs + 1, partial ? void 0 : lastgs);
    const tail = partial ? [] : pattern.slice(lastgs + 1);
    const segments = [[[], 0]];
    let current = segments[0];
    let nonGsParts = 0;
    const nonGsPartsSums = [0];
    for (const b of body) {
      if (b === GLOBSTAR) {
        nonGsPartsSums.push(nonGsParts);
        current = [[], 0];
        segments.push(current);
      } else {
        current[0].push(b);
        nonGsParts++;
      }
    }
    segments.forEach((b, i) => {
      b[1] = nonGsParts - nonGsPartsSums[i];
    });
    const parts = { head, body, tail, segments };
    byStart[key] = parts;
    return parts;
  }
  // return false for "nope, not matching"
  // return null for "not matching, cannot keep trying"
  #matchGlobStarBodySections(file, bodySegments, fileLength, fileIndex, bodyIndex, partial, globStarDepth, sawTail, tried) {
    const bs = bodySegments[bodyIndex];
    if (!bs) {
      if (partial) {
        return fileIndex >= fileLength || fileIndex === fileLength - 1 && file[fileIndex] === "";
      }
      for (let i = fileIndex; i < fileLength; i++) {
        sawTail = true;
        const f = file[i];
        if (f === "." || f === ".." || !this.options.dot && f.startsWith(".")) {
          return false;
        }
      }
      return sawTail;
    }
    const [body, need] = bs;
    const after = partial ? fileLength : fileLength - need;
    while (fileIndex <= after) {
      if (fileIndex <= tried[bodyIndex])
        return false;
      tried[bodyIndex] = fileIndex;
      const m = this.#matchOne(file, body, partial, fileIndex, 0, fileIndex + body.length);
      if (m && globStarDepth < this.maxGlobstarRecursion) {
        const sub = this.#matchGlobStarBodySections(file, bodySegments, fileLength, fileIndex + body.length, bodyIndex + 1, partial, globStarDepth + 1, sawTail, tried);
        if (sub !== false) {
          return sub;
        }
      }
      if (fileIndex === after)
        break;
      const f = file[fileIndex];
      if (f === "." || f === ".." || !this.options.dot && f.startsWith(".")) {
        return false;
      }
      fileIndex++;
    }
    return partial || null;
  }
  #matchOne(file, pattern, partial, fileIndex, patternIndex, fileEnd = file.length) {
    let fi;
    let pi;
    let pl;
    let fl;
    for (fi = fileIndex, pi = patternIndex, fl = Math.min(fileEnd, file.length), pl = pattern.length; fi < fl && pi < pl; fi++, pi++) {
      let p = pattern[pi];
      let f = file[fi];
      if (p === false || p === GLOBSTAR) {
        return false;
      }
      if (!portionMatch(p, f))
        return false;
    }
    if (fi === fl && pi === pl) {
      return true;
    } else if (fi === fl) {
      return partial;
    } else if (pi === pl) {
      return fi === fl - 1 && file[fi] === "";
    } else {
      throw new Error("wtf?");
    }
  }
  braceExpand() {
    return braceExpand(this.pattern, this.options);
  }
  // Expand braces, except numeric ranges such as {0..999} with at
  // least RANGE_MIN values. Each of those stays in its pattern as
  // `<mark>0..999<mark>`, for the Matcher to test. If a range might
  // be inside a [...] class, expand all of them instead.
  #expandBraces() {
    const { pattern } = this;
    if (this.options.nobrace)
      return this.braceExpand();
    let code = 57344;
    while (pattern.includes(String.fromCharCode(code))) {
      if (++code > 63743)
        return this.braceExpand();
    }
    const mark = String.fromCharCode(code);
    let found = false;
    const marked = pattern.replace(rangeRe, (m, lo, hi) => {
      const a = Number(lo);
      const b = Number(hi);
      if (!Number.isSafeInteger(a) || !Number.isSafeInteger(b) || Math.abs(a - b) + 1 < RANGE_MIN) {
        return m;
      }
      found = true;
      return `${mark}${lo}..${hi}${mark}`;
    });
    if (!found)
      return this.braceExpand();
    const set = braceExpand(marked, this.options);
    for (const p of set) {
      for (const portion of p.split("/")) {
        const c = portion.indexOf("[");
        if (c !== -1 && c < portion.lastIndexOf(mark)) {
          return this.braceExpand();
        }
        if (!this.options.noext && inRepeatOrNegExt(portion, mark)) {
          return this.braceExpand();
        }
      }
    }
    this.#rangeMark = mark;
    return set;
  }
  parse(pattern) {
    assertValidPattern(pattern);
    const options = this.options;
    if (pattern === "**")
      return GLOBSTAR;
    if (pattern === "")
      return "";
    const { nocase, nocaseMagicOnly, noext = false, dot, normalize: normalize2 } = options;
    const rangeMark = this.#rangeMark;
    const lit2 = rangeMark && pattern.includes(rangeMark) ? void 0 : literal(pattern, noext);
    if (lit2 !== void 0 && !(nocase && !nocaseMagicOnly && pattern.toUpperCase() !== pattern.toLowerCase())) {
      return this.#norm(lit2);
    }
    if (this.#pending)
      return PENDING;
    let m = this.#matchers.get(pattern);
    if (!m) {
      if (!noext)
        assertValidExtglobs(pattern);
      m = new Matcher(pattern, {
        nocase,
        noext,
        dot,
        normalize: normalize2,
        ...rangeMark && { rangeMark }
      });
      this.#matchers.set(pattern, m);
    }
    return m;
  }
  #slashSplit(p) {
    if (this.preserveMultipleSlashes) {
      return p.split("/");
    } else if (this.isWindows && /^\/\/[^/]+/.test(p)) {
      return ["", ...p.split(/\/+/)];
    } else {
      return p.split(/\/+/);
    }
  }
  match(f, partial = this.partial) {
    if (this.comment) {
      return false;
    }
    if (this.empty) {
      return f === "";
    }
    if (f === "/" && partial) {
      return true;
    }
    const options = this.options;
    let split = this.#cachedSplit(f);
    if (!split) {
      if (!partial && !this.#form && (this.#endCheck || this.#literalCheck) && lastChecked !== f) {
        lastChecked = f;
        const can = this.#canMatch(f);
        if (can === "no")
          return options.flipNegate ? false : this.negate;
        if (can === "yes")
          return options.flipNegate ? true : !this.negate;
      }
      split = this.#split(f);
    }
    const ff = split.parts;
    const resolved = this.#level2 ? split.resolved ??= this.#levelTwoFileOptimize(ff) : ff;
    const set = this.set;
    let filename = ff[ff.length - 1];
    if (!filename) {
      for (let i = ff.length - 2; !filename && i >= 0; i--) {
        filename = ff[i];
      }
    }
    for (let r = 0; r < set.length; r++) {
      const pattern = set[r];
      const shape = partial ? void 0 : this.#shapes[r];
      const hit = shape === "base" ? portionMatch(pattern[0], filename) : shape ? this.#matchShape(resolved, pattern, shape) : options.matchBase && pattern.length === 1 ? this.#matchRow([filename], [filename], pattern, partial) : this.#matchRow(ff, resolved, pattern, partial);
      if (hit) {
        if (options.flipNegate) {
          return true;
        }
        return !this.negate;
      }
    }
    if (options.flipNegate) {
      return false;
    }
    return this.negate;
  }
  static defaults(def) {
    return minimatch.defaults(def).Minimatch;
  }
};
minimatch.Minimatch = Minimatch;
minimatch.escape = escape;
minimatch.unescape = unescape;

// packages/cli/dist/ignore-patterns.js
var globOptions = {
  platform: "linux",
  nonegate: true,
  windowsPathsNoEscape: true
};
function parseIgnoreFile(content) {
  const patterns = [];
  for (const line of content.split(/\r?\n/)) {
    const pattern = line.split("#", 1)[0].trim();
    if (!pattern)
      continue;
    const colon = pattern.indexOf(":");
    if (colon === -1) {
      patterns.push({ glob: pattern });
    } else {
      const ruleId = pattern.slice(0, colon).trim();
      const glob = pattern.slice(colon + 1).trim();
      if (ruleId && glob)
        patterns.push({ ruleId, glob });
    }
  }
  return patterns;
}
function matchesIgnore(finding, patterns, relativeFile) {
  const variableGlobs = [];
  for (const { ruleId, glob } of patterns) {
    if (!ruleId && (glob.startsWith(".") || glob.includes("/"))) {
      if (relativeFile !== void 0 && !posix.isAbsolute(relativeFile) && !relativeFile.startsWith("../") && minimatch(glob.includes("/") ? relativeFile : posix.basename(relativeFile), glob.replace(/^\.\//, ""), {
        ...globOptions,
        nocase: process.platform === "darwin" || process.platform === "win32",
        nocaseMagicOnly: true,
        dot: true
      })) {
        return true;
      }
    } else if (!ruleId || ruleId === finding.id) {
      variableGlobs.push(glob);
    }
  }
  return finding.variables.length > 0 && finding.variables.every((variable) => variableGlobs.some((glob) => minimatch(variable, glob, {
    ...globOptions,
    nocase: false
  })));
}

// packages/cli/dist/ignore.js
var IGNORE_NAME = ".dotscopeignore";
function readIgnoreFile(path2, optional) {
  try {
    return { directory: dirname(path2), patterns: parseIgnoreFile(readFileSync(path2, "utf8")) };
  } catch (err) {
    const code = err && typeof err === "object" && "code" in err ? String(err.code) : "ERROR";
    if (optional && code === "ENOENT")
      return void 0;
    throw new Error(`could not read ignore file "${sanitizeTerminal(path2)}" (${code})`);
  }
}
function loadIgnore(cwd, files, explicitPath) {
  const directories = /* @__PURE__ */ new Map();
  function discover(directory) {
    if (directories.has(directory))
      return directories.get(directory);
    const local = readIgnoreFile(resolve(directory, IGNORE_NAME), true);
    const parent = dirname(directory);
    const found = local ?? (parent !== directory && !existsSync(resolve(directory, ".git")) ? discover(parent) : void 0);
    directories.set(directory, found);
    return found;
  }
  const explicit = explicitPath !== void 0 ? readIgnoreFile(resolve(cwd, explicitPath), false) : void 0;
  const byFile = /* @__PURE__ */ new Map();
  for (const file of files) {
    const absolute = resolve(cwd, file);
    const ignore = explicit ?? discover(dirname(absolute));
    if (ignore) {
      byFile.set(file, {
        patterns: ignore.patterns,
        relativeFile: relative(ignore.directory, absolute).split(sep2).join("/")
      });
    }
  }
  return (finding) => {
    const ignore = finding.file === void 0 ? void 0 : byFile.get(finding.file);
    return ignore !== void 0 && matchesIgnore(finding, ignore.patterns, ignore.relativeFile);
  };
}

// packages/cli/dist/sarif.js
import { isAbsolute, sep as sep3 } from "node:path";
import { pathToFileURL } from "node:url";
var LEVELS = {
  critical: "error",
  high: "error",
  medium: "warning",
  low: "note",
  info: "note"
};
function artifactUri(file) {
  if (isAbsolute(file))
    return pathToFileURL(file).href;
  return file.split(sep3).map(encodeURIComponent).join("/");
}
function twilioPair(finding) {
  if (finding.id !== "twilio-auth-token")
    return;
  for (const note of finding.notes ?? []) {
    const match2 = /^Paired credentials found on lines ([1-9]\d*) and ([1-9]\d*)\.$/.exec(note);
    if (match2)
      return { sidLine: Number(match2[1]), tokenLine: Number(match2[2]) };
  }
}
function physicalLocation(uri, startLine) {
  return { artifactLocation: { uri }, region: { startLine } };
}
function formatSarif(report) {
  const rules = /* @__PURE__ */ new Map();
  const results = report.findings.map((finding) => {
    if (!rules.has(finding.id)) {
      rules.set(finding.id, {
        id: finding.id,
        shortDescription: { text: `dotscope detection: ${finding.id}` }
      });
    }
    const { live } = finding;
    const uri = finding.file ? artifactUri(finding.file) : void 0;
    const pair2 = twilioPair(finding);
    return {
      ruleId: finding.id,
      level: LEVELS[finding.severity],
      message: {
        text: finding.publicExposure ? "Credential exposed through a public environment variable. Value omitted." : `Detected ${finding.id}. Value omitted.`
      },
      locations: finding.locations ? finding.locations.flatMap(({ file, line, variable }) => file === void 0 ? [] : [{
        physicalLocation: physicalLocation(artifactUri(file), line),
        message: { text: variable }
      }]) : uri ? [{
        physicalLocation: physicalLocation(uri, pair2?.tokenLine ?? finding.line)
      }] : void 0,
      relatedLocations: !finding.locations && uri && pair2 ? [{
        id: 1,
        physicalLocation: physicalLocation(uri, pair2.sidLine),
        message: { text: "Paired Twilio Account SID." }
      }] : void 0,
      properties: live === void 0 ? void 0 : {
        liveVerification: live.status,
        liveScopeAvailability: live.scopeAvailability,
        liveScopeLimitation: live.scopeAvailability === "unavailable" ? live.scopeNote : void 0
      }
    };
  });
  return JSON.stringify({
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [{
      tool: { driver: { name: "dotscope", version: report.version, rules: [...rules.values()] } },
      results
    }]
  }, null, 2) + "\n";
}

// packages/cli/dist/index.js
var HELP_TEXT = `dotscope v${CORE_VERSION} \u2014 .env secret impact checker (offline by default)

Usage:
  dotscope [options] [files...]

Arguments:
  files                 One or more .env files to inspect.
                        Defaults to .env* files in the current directory
                        (skipping .env.example, .env.sample, .env.template).

Options:
  --format <format>     Output format: table, json, sarif (default: table)
  --json                Alias for --format json when --format is not set
  --live                Opt in to read-only scope checks with supported providers
  --fail-on <severity>  Exit with code 1 if any finding is >= severity
                        Values: info, low, medium, high, critical, none (default: high)
  --ignore-file <path>  Use this file instead of discovering .dotscopeignore
  --no-ignore           Disable all finding suppressions
  --no-color            Disable ANSI colors in table output
  -v, --version         Print version and exit
  -h, --help            Show this help message

Exit codes:
  0  No findings at or above --fail-on threshold
  1  One or more findings at or above --fail-on threshold
  2  CLI usage error or unreadable file
`;
var IGNORED_TEMPLATE_NAMES = /* @__PURE__ */ new Set([
  ".env.example",
  ".env.sample",
  ".env.template",
  ".env.dist"
]);
function discoverEnvFiles(cwd) {
  const entries = readdirSync(cwd);
  const matched = entries.filter((name) => {
    if (name !== ".env" && !name.startsWith(".env."))
      return false;
    if (IGNORED_TEMPLATE_NAMES.has(name.toLowerCase()))
      return false;
    try {
      return statSync(resolve2(cwd, name)).isFile();
    } catch {
      return false;
    }
  }).sort();
  return matched;
}
function parseFailOn(value) {
  const normalized = value.toLowerCase();
  if (normalized === "none")
    return "none";
  if (SEVERITY_ORDER.includes(normalized)) {
    return normalized;
  }
  return null;
}
function runCli(argv, io = {}) {
  const cwd = io.cwd ?? process.cwd();
  const stdout = io.stdout ?? ((s) => process.stdout.write(s));
  const stderr = io.stderr ?? ((s) => process.stderr.write(s));
  const isTTY = io.isTTY ?? Boolean(process.stdout.isTTY);
  let parsed;
  try {
    parsed = parseArgs({
      args: [...argv],
      allowPositionals: true,
      options: {
        format: { type: "string" },
        json: { type: "boolean", default: false },
        live: { type: "boolean", default: false },
        "fail-on": { type: "string", default: "high" },
        "ignore-file": { type: "string" },
        "no-ignore": { type: "boolean", default: false },
        "no-color": { type: "boolean", default: false },
        color: { type: "boolean", default: true },
        help: { type: "boolean", short: "h", default: false },
        version: { type: "boolean", short: "v", default: false }
      }
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    stderr(`dotscope: ${msg}
Run 'dotscope --help' for usage.
`);
    return 2;
  }
  if (parsed.values.help) {
    stdout(HELP_TEXT);
    return 0;
  }
  if (parsed.values.version) {
    stdout(`${CORE_VERSION}
`);
    return 0;
  }
  const format = parsed.values.format ?? (parsed.values.json ? "json" : "table");
  if (format !== "table" && format !== "json" && format !== "sarif") {
    stderr(`dotscope: invalid --format value "${sanitizeTerminal(format)}". Expected one of: table, json, sarif.
`);
    return 2;
  }
  const failOn = parseFailOn(parsed.values["fail-on"]);
  if (!failOn) {
    stderr(`dotscope: invalid --fail-on value "${parsed.values["fail-on"]}". Expected one of: info, low, medium, high, critical, none.
`);
    return 2;
  }
  const requestedFiles = parsed.positionals.length > 0 ? parsed.positionals : discoverEnvFiles(cwd);
  if (requestedFiles.length === 0) {
    stderr(`dotscope: no .env files found in ${cwd}. Pass a file path explicitly (e.g. dotscope .env.local).
`);
    return 2;
  }
  const inputs = [];
  for (const fileArg of requestedFiles) {
    const absPath = resolve2(cwd, fileArg);
    try {
      const content = readFileSync2(absPath, "utf8");
      const displayPath = relative2(cwd, absPath) || basename(absPath);
      inputs.push({ file: displayPath, content });
    } catch (err) {
      const code = err && typeof err === "object" && "code" in err ? String(err.code) : "ERROR";
      stderr(`dotscope: could not read "${fileArg}" (${code})
`);
      return 2;
    }
  }
  let ignore;
  if (!parsed.values["no-ignore"]) {
    try {
      ignore = loadIgnore(cwd, inputs.map(({ file }) => file), parsed.values["ignore-file"]);
    } catch (err) {
      stderr(`dotscope: ${err instanceof Error ? err.message : String(err)}
`);
      return 2;
    }
  }
  const report = scanFiles(inputs, {
    ignore,
    nowMs: io.nowMs,
    scannedAt: io.scannedAt
  });
  const { live, color, "no-color": noColor } = parsed.values;
  const exitCode2 = failOn !== "none" && shouldFail(report, failOn) ? 1 : 0;
  function finish() {
    if (format === "sarif") {
      for (const warning of report.warnings) {
        stderr(`dotscope: line ${warning.line}: ${sanitizeTerminal(warning.message)}
`);
      }
      stdout(formatSarif(report));
    } else if (format === "json") {
      stdout(formatJson(report));
    } else {
      const useColor = isTTY && !noColor && color && process.env["NO_COLOR"] === void 0;
      stdout(formatTable(report, { color: useColor, live }));
    }
    return exitCode2;
  }
  return live ? verifyFindings(report, inputs, stderr).then(finish) : finish();
}

// packages/cli/dist/bin.js
var exitCode = await runCli(process.argv.slice(2));
process.exitCode = exitCode;
