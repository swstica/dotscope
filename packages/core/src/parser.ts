import type { EnvEntry, ParseResult, ParseWarning, QuoteStyle } from "./types.js";

const KEY_REGEX = /^[A-Za-z_][A-Za-z0-9_.-]*$/;
const MAX_INTERPOLATED_LENGTH = 65_536;

function stripBom(input: string): string {
  return input.charCodeAt(0) === 0xfeff ? input.slice(1) : input;
}

function unescapeDoubleQuoted(raw: string): string {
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
          out += "\t";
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
          // Preserve \$ so the interpolation pass treats it as an escaped literal '$'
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

function stripInlineComment(raw: string): string {
  const hashIdx = raw.indexOf("#");
  if (hashIdx !== -1) {
    return raw.slice(0, hashIdx).trimEnd();
  }
  return raw.trimEnd();
}

function interpolateValue(
  value: string,
  envMap: Map<string, string>,
  visiting: Set<string>,
  refs: Set<string>
): { value: string; truncated: boolean } {
  // Replace ${VAR}, ${VAR:-default}, ${VAR-default}, and $VAR (unless escaped with \$)
  let out = "";
  let truncated = false;
  let i = 0;

  const append = (chunk: string): boolean => {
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
      if (!append("$")) break;
      i += 2;
      continue;
    }
    if (value[i] === "$") {
      if (value[i + 1] === "{") {
        const closeIdx = value.indexOf("}", i + 2);
        if (closeIdx !== -1) {
          const expr = value.slice(i + 2, closeIdx);
          let varName = expr;
          let fallback: string | undefined;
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
              if (!append(resolved ?? "")) break;
            } else if (fallback !== undefined) {
              if (!append(fallback)) break;
            }
            i = closeIdx + 1;
            continue;
          }
        }
      } else {
        const match = value.slice(i + 1).match(/^([A-Za-z_][A-Za-z0-9_]*)/);
        if (match?.[1]) {
          const varName = match[1];
          refs.add(varName);
          if (!visiting.has(varName) && envMap.has(varName)) {
            if (!append(envMap.get(varName) ?? "")) break;
          }
          i += 1 + varName.length;
          continue;
        }
      }
    }
    if (!append(value[i] ?? "")) break;
    i++;
  }
  return { value: out, truncated };
}

/**
 * Parse a .env file into structured entries.
 * Supports: quotes (single, double, backtick), multiline values, `export ` prefix,
 * comments, escape sequences, and `${VAR}` / `$VAR` interpolation.
 */
export function parseEnv(content: string): ParseResult {
  const normalized = stripBom(content).replace(/\r\n/g, "\n").replace(/\r/g, "\n");
  const lines = normalized.split("\n");
  const entries: EnvEntry[] = [];
  const warnings: ParseWarning[] = [];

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
        message: `Skipping malformed line without '='`,
      });
      i++;
      continue;
    }

    const key = working.slice(0, eqIdx).trim();
    if (!KEY_REGEX.test(key)) {
      warnings.push({
        line: startLine,
        message: "Skipping invalid variable name",
      });
      i++;
      continue;
    }

    const afterEq = working.slice(eqIdx + 1).trimStart();
    let quoteStyle: QuoteStyle = "none";
    let rawValue = "";
    let value = "";
    let endLine = startLine;

    const firstChar = afterEq[0];
    if (firstChar === '"' || firstChar === "'" || firstChar === "`") {
      quoteStyle =
        firstChar === '"' ? "double" : firstChar === "'" ? "single" : "backtick";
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
                message: `Unexpected trailing characters after closing quote for ${key}`,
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
          message: `Unterminated ${quoteStyle}-quoted value for ${key}`,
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
      exported,
    });
  }

  // Second pass: resolve ${VAR} and $VAR interpolation in declaration order
  const envMap = new Map<string, string>();
  for (const entry of entries) {
    if (entry.quoteStyle !== "single" && entry.value.includes("$")) {
      const refs = new Set<string>();
      const visiting = new Set<string>([entry.key]);
      const interpolated = interpolateValue(entry.value, envMap, visiting, refs);
      entry.value = interpolated.value;
      if (interpolated.truncated) {
        warnings.push({
          line: entry.line,
          message: `Truncated interpolated value for ${entry.key} (exceeded ${MAX_INTERPOLATED_LENGTH} chars)`,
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
