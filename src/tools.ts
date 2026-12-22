import { realpath, readFile, stat } from "node:fs/promises";
import { resolve, sep } from "node:path";
import { ToolError, type ToolDefinition } from "./sandbox.js";

/**
 * Three example tools that demonstrate where the real boundaries live.
 * The sandbox gates (allowlist, schema, timeout, output cap) are
 * generic; each tool still enforces its own domain boundary:
 *   - read_file:  paths must stay inside a root directory
 *   - calculator: arithmetic only, parsed by hand, never eval
 *   - http_get:   hosts must be on an explicit allowlist, redirects too
 */

export function createReadFileTool(rootDir: string): ToolDefinition {
  return {
    name: "read_file",
    capabilities: ["read"],
    description: "Read a UTF-8 text file inside the configured root directory.",
    inputSchema: {
      type: "object",
      required: ["path"],
      additionalProperties: false,
      properties: {
        path: { type: "string", minLength: 1, maxLength: 512 },
      },
    },
    handler: async (args) => {
      const requested = args["path"] as string;
      const root = await realpath(rootDir);
      const target = resolve(root, requested);
      let real: string;
      try {
        real = await realpath(target);
      } catch {
        throw new ToolError("FILE_NOT_FOUND", `no such file: ${requested}`);
      }
      if (real !== root && !real.startsWith(root + sep)) {
        throw new ToolError("PATH_OUTSIDE_ROOT", `path escapes the sandbox root: ${requested}`);
      }
      const info = await stat(real);
      if (!info.isFile()) {
        throw new ToolError("NOT_A_FILE", `not a regular file: ${requested}`);
      }
      return readFile(real, "utf8");
    },
  };
}

/** Recursive-descent arithmetic evaluator. No eval, no identifiers. */
export function evaluateExpression(source: string): number {
  let pos = 0;

  function fail(message: string): never {
    throw new ToolError("INVALID_EXPRESSION", `${message} at position ${pos}`);
  }

  function skipSpaces(): void {
    while (pos < source.length && source[pos] === " ") pos += 1;
  }

  function parseNumber(): number {
    skipSpaces();
    const start = pos;
    let seenDigit = false;
    let seenDot = false;
    while (pos < source.length) {
      const ch = source[pos] as string;
      if (ch >= "0" && ch <= "9") {
        seenDigit = true;
        pos += 1;
      } else if (ch === "." && !seenDot) {
        seenDot = true;
        pos += 1;
      } else {
        break;
      }
    }
    if (!seenDigit) fail("expected a number");
    return Number(source.slice(start, pos));
  }

  function parseFactor(): number {
    skipSpaces();
    const ch = source[pos];
    if (ch === "-") {
      pos += 1;
      return -parseFactor();
    }
    if (ch === "+") {
      pos += 1;
      return parseFactor();
    }
    if (ch === "(") {
      pos += 1;
      const value = parseExpression();
      skipSpaces();
      if (source[pos] !== ")") fail("expected closing parenthesis");
      pos += 1;
      return value;
    }
    return parseNumber();
  }

  function parseTerm(): number {
    let value = parseFactor();
    for (;;) {
      skipSpaces();
      const ch = source[pos];
      if (ch === "*" || ch === "/" || ch === "%") {
        pos += 1;
        const rhs = parseFactor();
        if ((ch === "/" || ch === "%") && rhs === 0) {
          throw new ToolError("DIVISION_BY_ZERO", "division by zero");
        }
        value = ch === "*" ? value * rhs : ch === "/" ? value / rhs : value % rhs;
      } else {
        return value;
      }
    }
  }

  function parseExpression(): number {
    let value = parseTerm();
    for (;;) {
      skipSpaces();
      const ch = source[pos];
      if (ch === "+" || ch === "-") {
        pos += 1;
        const rhs = parseTerm();
        value = ch === "+" ? value + rhs : value - rhs;
      } else {
        return value;
      }
    }
  }

  const result = parseExpression();
  skipSpaces();
  if (pos !== source.length) fail("unexpected trailing input");
  if (!Number.isFinite(result)) {
    throw new ToolError("INVALID_EXPRESSION", "result is not a finite number");
  }
  return result;
}

export function createCalculatorTool(): ToolDefinition {
  return {
    name: "calculator",
    capabilities: ["read"],
    description: "Evaluate an arithmetic expression (+ - * / % and parentheses). No variables, no functions.",
    inputSchema: {
      type: "object",
      required: ["expression"],
      additionalProperties: false,
      properties: {
        expression: { type: "string", minLength: 1, maxLength: 200 },
      },
    },
    handler: (args) => String(evaluateExpression(args["expression"] as string)),
  };
}

export interface FetchResponseLike {
  status: number;
  headers?: { get(name: string): string | null };
  text(): Promise<string>;
}

export type FetchLike = (
  url: string,
  init: { method: string; redirect: "manual"; signal: AbortSignal },
) => Promise<FetchResponseLike>;

export interface HttpGetToolOptions {
  allowedHosts: string[];
  fetchImpl?: FetchLike;
  maxRedirects?: number;
}

const defaultFetch: FetchLike = async (url, init) => {
  const res = await fetch(url, init);
  return { status: res.status, headers: res.headers, text: () => res.text() };
};

export function createHttpGetTool(options: HttpGetToolOptions): ToolDefinition {
  const allowed = new Set(options.allowedHosts.map((host) => host.toLowerCase()));
  const fetchImpl = options.fetchImpl ?? defaultFetch;
  const maxRedirects = options.maxRedirects ?? 3;

  function checkUrl(raw: string): URL {
    let url: URL;
    try {
      url = new URL(raw);
    } catch {
      throw new ToolError("INVALID_URL", `not a valid URL: ${raw}`);
    }
    if (url.protocol !== "http:" && url.protocol !== "https:") {
      throw new ToolError("UNSUPPORTED_PROTOCOL", `protocol not allowed: ${url.protocol}`);
    }
    if (!allowed.has(url.hostname.toLowerCase())) {
      throw new ToolError("HOST_NOT_ALLOWED", `host is not on the allowlist: ${url.hostname}`);
    }
    return url;
  }

  return {
    name: "http_get",
    capabilities: ["network"],
    description: "HTTP GET against an explicit host allowlist. Redirects must stay on the allowlist.",
    inputSchema: {
      type: "object",
      required: ["url"],
      additionalProperties: false,
      properties: {
        url: { type: "string", minLength: 1, maxLength: 2048 },
      },
    },
    handler: async (args, ctx) => {
      let url = checkUrl(args["url"] as string);
      for (let hop = 0; hop <= maxRedirects; hop += 1) {
        const res = await fetchImpl(url.toString(), {
          method: "GET",
          redirect: "manual",
          signal: ctx.signal,
        });
        if (res.status >= 300 && res.status < 400) {
          const location = res.headers?.get("location");
          if (!location) {
            return `HTTP ${res.status} (redirect without Location)`;
          }
          if (hop === maxRedirects) {
            throw new ToolError("TOO_MANY_REDIRECTS", `exceeded ${maxRedirects} redirects`);
          }
          url = checkUrl(new URL(location, url).toString());
          continue;
        }
        const body = await res.text();
        return `HTTP ${res.status}\n${body}`;
      }
      throw new ToolError("TOO_MANY_REDIRECTS", `exceeded ${maxRedirects} redirects`);
    },
  };
}
