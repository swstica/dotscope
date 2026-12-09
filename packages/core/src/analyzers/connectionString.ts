import { redactSecret } from "../redact.js";
import type { ConnectionStringMetadata, EnvEntry, Finding, Severity } from "../types.js";

const SUPPORTED_PROTOCOLS = new Set([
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
  "mssql",
]);

const SUPERUSER_NAMES = new Set([
  "postgres",
  "root",
  "admin",
  "administrator",
  "sa",
  "superuser",
  "master",
  "default",
]);

const LOCAL_HOSTS = new Set(["localhost", "127.0.0.1", "::1", "0.0.0.0", "host.docker.internal"]);

const PASSWORD_QUERY_KEYS = new Set(["password", "sslpassword", "pwd"]);

const PROTOCOL_DISPLAY: Record<string, string> = {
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
  mssql: "SQL Server",
};

function safeDecodeURIComponent(value: string): string {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

function stripIpv6Brackets(host: string): string {
  return host.startsWith("[") && host.endsWith("]") ? host.slice(1, -1) : host;
}

function parseHostEntry(rawHost: string): { host: string; port?: string } {
  if (rawHost.startsWith("[")) {
    const closeIdx = rawHost.indexOf("]");
    if (closeIdx !== -1) {
      const host = rawHost.slice(1, closeIdx);
      const rest = rawHost.slice(closeIdx + 1);
      const port = rest.startsWith(":") ? rest.slice(1) || undefined : undefined;
      return { host, port };
    }
  }
  const colonIdx = rawHost.lastIndexOf(":");
  if (colonIdx !== -1 && rawHost.indexOf(":") === colonIdx) {
    return {
      host: rawHost.slice(0, colonIdx),
      port: rawHost.slice(colonIdx + 1) || undefined,
    };
  }
  return { host: rawHost };
}

function isLocalHostSpec(hostSpec: string): boolean {
  const parts = hostSpec
    .split(",")
    .map((p) => p.trim())
    .filter(Boolean);
  if (parts.length === 0) return false;
  return parts.every((part) => {
    const { host } = parseHostEntry(part);
    return LOCAL_HOSTS.has(stripIpv6Brackets(host).toLowerCase());
  });
}

export function parseConnectionString(value: string): ConnectionStringMetadata | null {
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

  // Split authority, path, and query manually so multi-host URLs
  // (e.g. mongodb://u:p@h1:27017,h2:27017/db) and malformed percent escapes never fail.
  const hashIdx = remainder.indexOf("#");
  const withoutHash = hashIdx === -1 ? remainder : remainder.slice(0, hashIdx);
  const queryIdx = withoutHash.indexOf("?");
  const queryStr = queryIdx === -1 ? "" : withoutHash.slice(queryIdx + 1);
  const beforeQuery = queryIdx === -1 ? withoutHash : withoutHash.slice(0, queryIdx);
  const slashIdx = beforeQuery.indexOf("/");
  const authority = slashIdx === -1 ? beforeQuery : beforeQuery.slice(0, slashIdx);
  const database =
    slashIdx === -1 ? undefined : beforeQuery.slice(slashIdx + 1).replace(/^\/+/, "") || undefined;

  let username: string | undefined;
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
      username = rawUser ? safeDecodeURIComponent(rawUser) : undefined;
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

  const hostEntries = hostPart
    .split(",")
    .map((h) => h.trim())
    .filter(Boolean);
  const firstParsed = hostEntries[0] ? parseHostEntry(hostEntries[0]) : undefined;
  const host =
    hostEntries.length > 1
      ? hostPart
      : firstParsed?.host
        ? stripIpv6Brackets(firstParsed.host)
        : undefined;
  const port = hostEntries.length === 1 ? firstParsed?.port : undefined;

  const hasPassword = hasUserinfoPassword || hasQueryPassword;
  const isSuperuser =
    username !== undefined && SUPERUSER_NAMES.has(username.toLowerCase());

  return {
    protocol,
    host,
    port,
    username,
    database,
    hasPassword,
    isSuperuser,
  };
}

export function analyzeConnectionString(
  entry: EnvEntry,
  file?: string
): Finding | null {
  const meta = parseConnectionString(entry.value);
  if (!meta || !meta.hasPassword) {
    return null;
  }

  const provider = PROTOCOL_DISPLAY[meta.protocol] ?? "Database";
  const isLocal = meta.host !== undefined && isLocalHostSpec(meta.host);
  const notes: string[] = [];

  let severity: Severity;
  if (isLocal) {
    severity = "low";
    notes.push(`Host "${meta.host}" appears to be local development.`);
  } else if (meta.isSuperuser) {
    severity = "critical";
    notes.push(`Uses privileged/default superuser account "${meta.username}".`);
  } else {
    severity = "high";
  }

  const blastRadius = meta.isSuperuser
    ? `Direct ${provider} connection with superuser credentials ("${meta.username}"). An attacker can read/drop all tables, alter roles, and exfiltrate the entire database.`
    : `Direct ${provider} connection string with embedded password${meta.host ? ` for ${meta.host}` : ""}. Grants direct read/write access to the database or cache.`;

  const smallestSafeScope = meta.isSuperuser
    ? `Create a dedicated application role (not "${meta.username}") with only SELECT/INSERT/UPDATE/DELETE on the single application database, and restrict network access by IP/VPC.`
    : `Use a least-privilege application user limited to one database/schema, require TLS, and restrict network access to your app's VPC or IP allowlist.`;

  return {
    id: `connection-string-${meta.protocol.replace("+", "-")}`,
    variable: entry.key,
    variables: [entry.key],
    file,
    line: entry.line,
    redactedValue: redactSecret(entry.value),
    provider,
    keyType: meta.isSuperuser
      ? "Superuser connection string"
      : "Connection string with password",
    severity,
    baseSeverity: severity,
    confidence: "certain",
    secretClass: "secret",
    publicExposure: false,
    blastRadius,
    smallestSafeScope,
    fixSteps: [
      `Create a dedicated least-privilege ${provider} user for this application (avoid "${meta.username ?? "admin"}").`,
      "Restrict database network access to private VPC/allowlisted IPs and enforce TLS (sslmode=require).",
      "Rotate the database password immediately if this .env was shared or committed.",
    ],
    notes: notes.length > 0 ? notes : undefined,
    connectionString: meta,
  };
}
