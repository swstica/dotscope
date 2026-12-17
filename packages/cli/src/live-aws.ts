import { createHash, createHmac } from "node:crypto";
import { AWS_IDENTITY_TARGET, unverified, type LiveRequest } from "./live-request.js";

const STS_REGION = "us-east-1";
const STS_SERVICE = "sts";

function sha256(text: string): string {
  return createHash("sha256").update(text).digest("hex");
}

function hmac(key: string | Buffer, text: string): Buffer {
  return createHmac("sha256", key).update(text).digest();
}

export function signIdentityRequest(
  accessKey: string,
  secretKey: string,
  sessionToken: string | undefined,
  now: Date
): Record<string, string> {
  const endpoint = new URL(AWS_IDENTITY_TARGET.url);
  const timestamp = now.toISOString().replace(/[-:]|\.\d{3}/g, "");
  const date = timestamp.slice(0, 8);
  const headers: Record<string, string> = {
    "content-type": "application/x-www-form-urlencoded; charset=utf-8",
    host: endpoint.host,
    "x-amz-date": timestamp,
  };
  if (sessionToken) headers["x-amz-security-token"] = sessionToken;
  const names = Object.keys(headers).sort();
  const signedHeaders = names.join(";");
  const canonicalHeaders = names.map((name) => `${name}:${headers[name]}\n`).join("");
  const canonicalRequest = [
    AWS_IDENTITY_TARGET.method, endpoint.pathname, "", canonicalHeaders,
    signedHeaders, sha256(AWS_IDENTITY_TARGET.body),
  ].join("\n");
  const scope = `${date}/${STS_REGION}/${STS_SERVICE}/aws4_request`;
  const stringToSign = ["AWS4-HMAC-SHA256", timestamp, scope, sha256(canonicalRequest)].join("\n");
  const signingKey = hmac(hmac(hmac(hmac(`AWS4${secretKey}`, date), STS_REGION), STS_SERVICE), "aws4_request");
  const signature = hmac(signingKey, stringToSign).toString("hex");
  headers.authorization = `AWS4-HMAC-SHA256 Credential=${accessKey}/${scope}, SignedHeaders=${signedHeaders}, Signature=${signature}`;
  return headers;
}

export function checkAws(
  request: LiveRequest,
  accessKey: string,
  secretKey: string,
  sessionToken: string | undefined,
  safe: (value: unknown) => string | undefined
) {
  if (sessionToken && !/^[A-Za-z0-9/+=]+$/.test(sessionToken)) {
    return unverified("AWS session token format not recognized.");
  }
  return request("AWS", signIdentityRequest(accessKey, secretKey, sessionToken, new Date()), async (response) => {
    const xml = await response.text();
    const result = xml.match(/<GetCallerIdentityResult>([\s\S]*?)<\/GetCallerIdentityResult>/)?.[1];
    const account = result?.match(/<Account>([0-9]{12})<\/Account>/)?.[1];
    const arn = result?.match(/<Arn>(arn:[\w:/+=,.@-]+)<\/Arn>/)?.[1];
    if (!account || !arn) return unverified("Unexpected AWS identity response.");
    const principal = arn.endsWith(":root") ? "root"
      : arn.includes(":user/") ? "IAM user"
      : arn.includes(":assumed-role/") || arn.includes(":role/") ? "IAM role"
      : "principal";
    const userId = safe(result?.match(/<UserId>([^<]+)<\/UserId>/)?.[1]);
    const identity = `AWS account ${safe(account) ?? "[redacted]"}; ${principal} ARN ${safe(arn) ?? "[redacted]"}`;
    return {
      verified: true,
      identity,
      message: `${identity}${userId ? `; user ID ${userId}` : ""}.`,
      scopeAvailability: "unavailable",
      scopeNote: "AWS sts:GetCallerIdentity returns caller identity only and does not expose IAM policies or permissions.",
    };
  });
}
