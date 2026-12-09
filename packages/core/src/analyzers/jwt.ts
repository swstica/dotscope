import { redactSecret } from "../redact.js";
import type { EnvEntry, Finding, JwtMetadata, Severity } from "../types.js";

const BASE64_CHARS =
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

function decodeBase64UrlToString(segment: string): string | null {
  if (!/^[A-Za-z0-9_-]+$/.test(segment)) {
    return null;
  }
  const padded = segment
    .replace(/-/g, "+")
    .replace(/_/g, "/")
    .padEnd(Math.ceil(segment.length / 4) * 4, "=");

  const bytes: number[] = [];
  for (let i = 0; i < padded.length; i += 4) {
    const c1 = BASE64_CHARS.indexOf(padded[i] ?? "");
    const c2 = BASE64_CHARS.indexOf(padded[i + 1] ?? "");
    const c3 = padded[i + 2] === "=" ? -1 : BASE64_CHARS.indexOf(padded[i + 2] ?? "");
    const c4 = padded[i + 3] === "=" ? -1 : BASE64_CHARS.indexOf(padded[i + 3] ?? "");
    if (c1 === -1 || c2 === -1 || (padded[i + 2] !== "=" && c3 === -1) || (padded[i + 3] !== "=" && c4 === -1)) {
      return null;
    }
    bytes.push((c1 << 2) | (c2 >> 4));
    if (c3 !== -1) {
      bytes.push(((c2 & 0x0f) << 4) | (c3 >> 2));
    }
    if (c4 !== -1) {
      bytes.push(((c3 & 0x03) << 6) | c4);
    }
  }

  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(new Uint8Array(bytes));
  } catch {
    return null;
  }
}

interface InternalDecodedJwt {
  meta: JwtMetadata;
  hasSupabaseRef: boolean;
}

function decodeJwtInternal(token: string, nowMs = Date.now()): InternalDecodedJwt | null {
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

  let header: unknown;
  let payload: unknown;
  try {
    header = JSON.parse(headerStr);
    payload = JSON.parse(payloadStr);
  } catch {
    return null;
  }

  if (
    typeof header !== "object" ||
    header === null ||
    Array.isArray(header) ||
    typeof payload !== "object" ||
    payload === null ||
    Array.isArray(payload)
  ) {
    return null;
  }

  const h = header as Record<string, unknown>;
  const p = payload as Record<string, unknown>;

  if (typeof h.alg !== "string" && typeof h.typ !== "string") {
    return null;
  }

  const exp = typeof p.exp === "number" ? p.exp : undefined;
  const nowSec = Math.floor(nowMs / 1000);
  const oneYearSec = 365 * 24 * 60 * 60;

  const isExpired = exp !== undefined ? exp < nowSec : false;
  const missingExp = exp === undefined;
  const expiresFarFuture = exp !== undefined ? exp - nowSec > oneYearSec : false;

  const role = typeof p.role === "string" ? p.role : undefined;
  const scope =
    typeof p.scope === "string"
      ? p.scope
      : typeof p.scp === "string"
        ? p.scp
        : Array.isArray(p.scp)
          ? p.scp.filter((s): s is string => typeof s === "string").join(" ")
          : undefined;
  const iss = typeof p.iss === "string" ? p.iss : undefined;
  const aud =
    typeof p.aud === "string"
      ? p.aud
      : Array.isArray(p.aud)
        ? p.aud.filter((a): a is string => typeof a === "string")
        : undefined;

  return {
    meta: {
      alg: typeof h.alg === "string" ? h.alg : undefined,
      role,
      scope,
      iss,
      aud,
      exp,
      isExpired,
      expiresFarFuture,
      missingExp,
    },
    hasSupabaseRef: typeof p.ref === "string",
  };
}

export function decodeJwt(token: string, nowMs = Date.now()): JwtMetadata | null {
  return decodeJwtInternal(token, nowMs)?.meta ?? null;
}

export function analyzeJwt(
  entry: EnvEntry,
  file?: string,
  nowMs = Date.now()
): Finding | null {
  const decoded = decodeJwtInternal(entry.value, nowMs);
  if (!decoded) {
    return null;
  }
  const jwt = decoded.meta;

  const isSupabase =
    jwt.iss === "supabase" ||
    (jwt.iss?.toLowerCase().includes("supabase") ?? false) ||
    (decoded.hasSupabaseRef &&
      (jwt.role === "service_role" || jwt.role === "anon"));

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
      blastRadius:
        "Bypasses Supabase Row Level Security (RLS) completely. Anyone with this JWT can read, modify, and delete every table, storage bucket, and user in the project.",
      smallestSafeScope:
        "Keep strictly in trusted server code (Edge Functions / API routes). In browser/mobile clients, use the anon/publishable key paired with Row Level Security policies.",
      fixSteps: [
        "Verify this key is never referenced in frontend code or public env prefixes.",
        "Use the Supabase anon/publishable key in client apps and enforce RLS on all tables.",
        "Rotate the JWT secret / service_role key in Supabase Dashboard -> Project Settings -> API if leaked.",
      ],
      createKeyUrl: "https://supabase.com/dashboard/project/_/settings/api",
      revokeKeyUrl: "https://supabase.com/dashboard/project/_/settings/api",
      docUrl: "https://supabase.com/docs/guides/api/api-keys",
      lastVerified: "2026-12-09",
      notes: jwt.expiresFarFuture
        ? ["JWT expires more than 1 year in the future (standard for Supabase project keys)."]
        : undefined,
      jwt,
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
      blastRadius:
        "Designed for public browser/mobile use. Security depends on Row Level Security (RLS) policies on your Supabase tables.",
      smallestSafeScope:
        "Safe in public frontend env vars as long as Row Level Security (RLS) is enabled on every table.",
      fixSteps: [
        "Confirm Row Level Security (RLS) is enabled on all public-schema tables in Supabase.",
      ],
      createKeyUrl: "https://supabase.com/dashboard/project/_/settings/api",
      revokeKeyUrl: "https://supabase.com/dashboard/project/_/settings/api",
      docUrl: "https://supabase.com/docs/guides/api/api-keys",
      lastVerified: "2026-12-09",
      jwt,
    };
  }

  // Generic JWT analysis
  const notes: string[] = [];
  const hasPrivilegedRole =
    jwt.role !== undefined &&
    /^(admin|superadmin|superuser|root|owner|service_role|system)$/i.test(jwt.role);
  const hasWildcardScope =
    jwt.scope !== undefined && /(^|\s)(\*|all|admin|root|write:\*)(\s|$)/i.test(jwt.scope);

  let severity: Severity = "medium";
  if (hasPrivilegedRole || hasWildcardScope) {
    severity = "critical";
  } else if (jwt.missingExp || jwt.expiresFarFuture) {
    severity = "high";
  } else if (jwt.isExpired) {
    severity = "low";
  }

  if (jwt.role) notes.push(`JWT role claim: "${jwt.role}".`);
  if (jwt.scope) notes.push(`JWT scope claim: "${jwt.scope}".`);
  if (jwt.iss) notes.push(`JWT issuer: "${jwt.iss}".`);
  if (jwt.missingExp) notes.push("JWT has no exp (expiration) claim — it never expires.");
  if (jwt.expiresFarFuture) notes.push("JWT expires more than 1 year in the future.");
  if (jwt.isExpired) notes.push("JWT appears expired based on its exp claim.");

  const blastRadius = hasPrivilegedRole
    ? `Privileged JWT (role: ${jwt.role}) grants administrative access to the target service${jwt.iss ? ` (${jwt.iss})` : ""}.`
    : hasWildcardScope
      ? `JWT carries broad/wildcard scopes (${jwt.scope}) on ${jwt.iss ?? "the target service"}.`
      : `Static JWT bearer token stored in .env${jwt.missingExp ? " with no expiration" : ""}. Anyone with it can authenticate as the token subject until revoked or expired.`;

  return {
    id: "generic-jwt",
    variable: entry.key,
    variables: [entry.key],
    file,
    line: entry.line,
    redactedValue: redactSecret(entry.value),
    provider: "JWT",
    keyType: hasPrivilegedRole
      ? `Privileged JWT (role: ${jwt.role})`
      : hasWildcardScope
        ? "Wildcard-scope JWT"
        : "Static JWT bearer token",
    severity,
    baseSeverity: severity,
    confidence: "certain",
    secretClass: "secret",
    publicExposure: false,
    blastRadius,
    smallestSafeScope:
      "Mint short-lived JWTs (minutes/hours) at runtime with explicit exp and minimal scopes instead of storing static tokens in .env.",
    fixSteps: [
      "Replace static JWTs in .env with runtime token exchange (OAuth client credentials or short-lived service tokens).",
      "Ensure newly minted tokens include an exp claim and the narrowest role/scope required.",
      "Rotate the signing secret or revoke this token if it was exposed.",
    ],
    notes: notes.length > 0 ? notes : undefined,
    jwt,
  };
}
