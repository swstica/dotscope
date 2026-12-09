import type { Finding } from "../types.js";

export const PUBLIC_PREFIXES: readonly string[] = [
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
  "PARCEL_PUBLIC_",
] as const;

export function getPublicPrefix(variableName: string): string | undefined {
  for (const prefix of PUBLIC_PREFIXES) {
    if (variableName.startsWith(prefix)) {
      return prefix;
    }
  }
  return undefined;
}

export function applyPublicPrefixCheck(
  finding: Finding,
  checkedVariables: readonly string[] = finding.variables
): Finding {
  const matchedPrefix = checkedVariables
    .map((v) => getPublicPrefix(v))
    .find((p): p is string => p !== undefined);

  if (!matchedPrefix) {
    return finding;
  }

  if (finding.secretClass === "publishable") {
    const notes = [...(finding.notes ?? [])];
    notes.push(
      `Publishable key under ${matchedPrefix}* — designed for browser/client use, no exposure risk.`
    );
    return {
      ...finding,
      publicExposure: false,
      publicPrefix: matchedPrefix,
      notes,
    };
  }

  if (finding.secretClass === "secret") {
    return {
      ...finding,
      severity: "critical",
      publicExposure: true,
      publicPrefix: matchedPrefix,
      blastRadius: `EXPOSED TO BROWSER (${matchedPrefix}*): bundled into client-side code where anyone can copy it from DevTools. ${finding.blastRadius}`,
      fixSteps: [
        `Remove the ${matchedPrefix} prefix immediately and move all calls using this secret to a server-side endpoint.`,
        "Rotate/revoke the exposed key right away if the app has ever been built or deployed.",
        ...finding.fixSteps,
      ],
    };
  }

  return finding;
}
