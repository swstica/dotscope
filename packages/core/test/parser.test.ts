import { describe, expect, it } from "vitest";
import { parseEnv } from "../src/parser.js";

describe("parseEnv", () => {
  it("parses basic key/value pairs, comments, and blank lines", () => {
    const input = `
# Top comment
FOO=bar
  BAR = baz  # inline comment
EMPTY=
ONLY_COMMENT=# not a value
`;
    const result = parseEnv(input);
    expect(result.warnings).toEqual([]);
    expect(result.entries.map((e) => [e.key, e.value, e.line])).toEqual([
      ["FOO", "bar", 3],
      ["BAR", "baz", 4],
      ["EMPTY", "", 5],
      ["ONLY_COMMENT", "", 6],
    ]);
  });

  it("supports export prefix and preserves # inside quotes", () => {
    const input = `
export API_HOST="https://example.com/#section"
export SINGLE='value # not comment'
export BACKTICK=\`hello # world\`
`;
    const result = parseEnv(input);
    expect(result.warnings).toEqual([]);
    expect(result.entries[0]?.exported).toBe(true);
    expect(result.entries[0]?.value).toBe("https://example.com/#section");
    expect(result.entries[1]?.value).toBe("value # not comment");
    expect(result.entries[2]?.value).toBe("hello # world");
  });

  it("handles double-quoted escape sequences and multiline values", () => {
    const input = `
ESCAPED="line1\\nline2\\t\\"quoted\\"\\\\end"
MULTILINE="-----BEGIN PRIVATE KEY-----
lineA
lineB
-----END PRIVATE KEY-----"
`;
    const result = parseEnv(input);
    expect(result.warnings).toEqual([]);
    expect(result.entries[0]?.value).toBe('line1\nline2\t"quoted"\\end');
    expect(result.entries[1]?.value).toBe(
      "-----BEGIN PRIVATE KEY-----\nlineA\nlineB\n-----END PRIVATE KEY-----"
    );
    expect(result.entries[1]?.line).toBe(3);
    expect(result.entries[1]?.endLine).toBe(6);
  });

  it("resolves ${VAR}, $VAR, and defaults, while skipping single-quoted values", () => {
    const input = `
DB_HOST=db.internal
DB_USER=app
DB_URL="postgres://\${DB_USER}:pass@$DB_HOST:\${DB_PORT:-5432}/app"
LITERAL='\${DB_HOST}'
ESCAPED_DOLLAR="\\$DB_HOST"
`;
    const result = parseEnv(input);
    expect(result.warnings).toEqual([]);
    expect(result.entries[2]?.value).toBe("postgres://app:pass@db.internal:5432/app");
    expect(result.entries[2]?.interpolatedFrom).toEqual(["DB_USER", "DB_HOST", "DB_PORT"]);
    expect(result.entries[3]?.value).toBe("${DB_HOST}");
    expect(result.entries[4]?.value).toBe("$DB_HOST");
  });

  it("strips UTF-8 BOM and handles CRLF line endings", () => {
    const input = "\uFEFFA=1\r\nB=2\r\n";
    const result = parseEnv(input);
    expect(result.entries.map((e) => [e.key, e.value])).toEqual([
      ["A", "1"],
      ["B", "2"],
    ]);
  });

  it("reports warnings on malformed lines and unterminated quotes without throwing", () => {
    const input = `
NOT_AN_ASSIGNMENT
123BAD=val
UNCLOSED="hello
world
`;
    const result = parseEnv(input);
    expect(result.warnings.length).toBe(3);
    expect(result.entries[0]?.key).toBe("UNCLOSED");
    expect(result.entries[0]?.value).toBe("hello\nworld\n");
  });
});
