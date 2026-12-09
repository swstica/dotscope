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

  // Parse using standard URL by normalizing custom scheme to http://
  const normalized = `http://${trimmed.slice(protoMatch[0].length)}`;
  let parsed: URL;
  try {
    parsed = new URL(normalized);
  } catch {
    return null;
  }

  const username = parsed.username ? decodeURIComponent(parsed.username) : undefined;
  const hasPassword = parsed.password.length > 0;
  const host = parsed.hostname || undefined;
  const port = parsed.port || undefined;
  const database = parsed.pathname.replace(/^\/+/, "") || undefined;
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
  const isLocal = meta.host !== undefined && LOCAL_HOSTS.has(meta.host.toLowerCase());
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
