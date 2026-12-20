import assert from "node:assert/strict";
import { mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, test } from "node:test";
import { ToolCallSandbox } from "../src/sandbox.js";
import {
  createCalculatorTool,
  createHttpGetTool,
  createReadFileTool,
  evaluateExpression,
  type FetchLike,
} from "../src/tools.js";

describe("calculator tool", () => {
  test("evaluates with precedence and parentheses", () => {
    assert.equal(evaluateExpression("2 + 3 * 4"), 14);
    assert.equal(evaluateExpression("(2 + 3) * 4"), 20);
    assert.equal(evaluateExpression("-5 + 2"), -3);
    assert.equal(evaluateExpression("10 % 3"), 1);
    assert.equal(evaluateExpression("1.5 * 2"), 3);
  });

  test("rejects identifiers, calls, and trailing garbage", () => {
    assert.throws(() => evaluateExpression("process.exit(1)"));
    assert.throws(() => evaluateExpression("2 + x"));
    assert.throws(() => evaluateExpression("2 3"));
    assert.throws(() => evaluateExpression("(2 + 3"));
    assert.throws(() => evaluateExpression(""));
  });

  test("division by zero is a typed error through the sandbox", async () => {
    const sandbox = new ToolCallSandbox();
    sandbox.register(createCalculatorTool());
    const result = await sandbox.execute("calculator", { expression: "1 / 0" });
    assert.equal(result.decision, "error");
    assert.equal(result.errorCode, "DIVISION_BY_ZERO");
  });
});

describe("read_file tool", () => {
  test("reads files inside the root and refuses escapes", async () => {
    const root = await mkdtemp(join(tmpdir(), "sandbox-root-"));
    await writeFile(join(root, "note.txt"), "inside the root", "utf8");
    const sandbox = new ToolCallSandbox();
    sandbox.register(createReadFileTool(root));

    const ok = await sandbox.execute("read_file", { path: "note.txt" });
    assert.equal(ok.decision, "allow");
    assert.equal(ok.output, "inside the root");

    const escape = await sandbox.execute("read_file", { path: "../outside.txt" });
    assert.equal(escape.decision, "error");
    assert.equal(escape.errorCode, "FILE_NOT_FOUND");

    const absolute = await sandbox.execute("read_file", { path: "/etc/passwd" });
    assert.equal(absolute.decision, "error");
    assert.equal(absolute.errorCode, "PATH_OUTSIDE_ROOT");

    const missing = await sandbox.execute("read_file", { path: "nope.txt" });
    assert.equal(missing.errorCode, "FILE_NOT_FOUND");

    const dir = await sandbox.execute("read_file", { path: "." });
    assert.equal(dir.errorCode, "NOT_A_FILE");
  });
});

describe("http_get tool", () => {
  function fakeFetch(routes: Record<string, { status: number; body?: string; location?: string }>): FetchLike {
    return async (url) => {
      const route = routes[url];
      if (!route) return { status: 404, text: async () => "not found" };
      return {
        status: route.status,
        headers: { get: (name) => (name.toLowerCase() === "location" ? (route.location ?? null) : null) },
        text: async () => route.body ?? "",
      };
    };
  }

  test("fetches allowlisted hosts and denies others before any request", async () => {
    let requested = false;
    const sandbox = new ToolCallSandbox();
    sandbox.register(
      createHttpGetTool({
        allowedHosts: ["example.com"],
        fetchImpl: async (url, init) => {
          requested = true;
          return fakeFetch({ "https://example.com/data": { status: 200, body: "payload" } })(url, init);
        },
      }),
    );

    const ok = await sandbox.execute("http_get", { url: "https://example.com/data" });
    assert.equal(ok.decision, "allow");
    assert.equal(ok.output, "HTTP 200\npayload");

    requested = false;
    const denied = await sandbox.execute("http_get", { url: "https://169.254.169.254/latest/meta-data" });
    assert.equal(denied.decision, "error");
    assert.equal(denied.errorCode, "HOST_NOT_ALLOWED");
    assert.equal(requested, false);
  });

  test("redirects must stay on the allowlist", async () => {
    const sandbox = new ToolCallSandbox();
    sandbox.register(
      createHttpGetTool({
        allowedHosts: ["example.com"],
        fetchImpl: fakeFetch({
          "https://example.com/start": { status: 302, location: "https://example.com/end" },
          "https://example.com/end": { status: 200, body: "landed" },
          "https://example.com/evil": { status: 302, location: "https://attacker.example/steal" },
        }),
      }),
    );

    const followed = await sandbox.execute("http_get", { url: "https://example.com/start" });
    assert.equal(followed.output, "HTTP 200\nlanded");

    const blocked = await sandbox.execute("http_get", { url: "https://example.com/evil" });
    assert.equal(blocked.decision, "error");
    assert.equal(blocked.errorCode, "HOST_NOT_ALLOWED");
  });

  test("rejects non-http protocols and malformed URLs", async () => {
    const sandbox = new ToolCallSandbox();
    sandbox.register(createHttpGetTool({ allowedHosts: ["example.com"], fetchImpl: fakeFetch({}) }));
    const file = await sandbox.execute("http_get", { url: "file:///etc/passwd" });
    assert.equal(file.errorCode, "UNSUPPORTED_PROTOCOL");
    const garbage = await sandbox.execute("http_get", { url: "not a url" });
    assert.equal(garbage.errorCode, "INVALID_URL");
  });
});
