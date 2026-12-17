import { setTimeout as delay } from "node:timers/promises";
import type { LiveScopeAvailability } from "@dotscope/core";

const TARGETS = {
  GitHub: { method: "GET", url: "https://api.github.com/user" },
  AWS: Object.freeze({
    method: "POST",
    url: "https://sts.amazonaws.com/",
    body: "Action=GetCallerIdentity&Version=2011-06-15",
  }),
  Stripe: { method: "GET", url: "https://api.stripe.com/v1/account" },
  Slack: { method: "POST", url: "https://slack.com/api/auth.test" },
  OpenAI: { method: "GET", url: "https://api.openai.com/v1/models" },
} as const;

export type LiveProvider = keyof typeof TARGETS;
export const AWS_IDENTITY_TARGET = TARGETS.AWS;

export interface LiveResult {
  verified: boolean;
  message: string;
  identity?: string;
  scopes?: string[];
  scopeAvailability: LiveScopeAvailability;
  scopeNote?: string;
}

export function unverified(message: string): LiveResult {
  return { verified: false, message, scopeAvailability: "unknown" };
}

export function createLiveRequest(announce: (text: string) => void) {
  let nextRequestAt = 0;
  return async (
    provider: LiveProvider,
    headers: Record<string, string>,
    inspect: (response: Response) => LiveResult | Promise<LiveResult>
  ): Promise<LiveResult> => {
    const target = TARGETS[provider];
    const remaining = nextRequestAt - performance.now();
    if (remaining > 0) await delay(Math.ceil(remaining));
    nextRequestAt = performance.now() + 250;

    announce(`dotscope: live ${provider} ${target.method} ${target.url}${
      provider === "AWS" ? " (sts:GetCallerIdentity)" : ""
    }\n`);
    const signal = AbortSignal.timeout(5_000);
    let response: Response | undefined;
    try {
      response = await fetch(target.url, {
        method: target.method,
        body: "body" in target ? target.body : undefined,
        headers,
        redirect: "manual",
        signal,
      });
      if (response.status === 401 || response.status === 403) {
        return unverified(`Authentication or permission refused (HTTP ${response.status}).`);
      }
      if (response.status >= 300 && response.status < 400) {
        return unverified("Redirect refused.");
      }
      if (response.status === 429) return unverified("Rate limited (HTTP 429).");
      if (!response.ok) return unverified(`Provider returned HTTP ${response.status}.`);
      return await inspect(response);
    } catch {
      return unverified(signal.aborted ? "Request timed out." : "Request or response could not be processed.");
    } finally {
      if (response?.body && !response.body.locked && !response.bodyUsed) {
        void response.body.cancel().catch(() => {});
      }
    }
  };
}

export type LiveRequest = ReturnType<typeof createLiveRequest>;
