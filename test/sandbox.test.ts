import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { ToolCallSandbox, ToolError, hashArgs } from "../src/sandbox.js";

function echoSandbox(options: ConstructorParameters<typeof ToolCallSandbox>[0] = {}): ToolCallSandbox {
  const sandbox = new ToolCallSandbox(options);
  sandbox.register({
    name: "echo",
    description: "Echoes text back.",
    inputSchema: {
      type: "object",
      required: ["text"],
      additionalProperties: false,
      properties: { text: { type: "string", maxLength: 100_000 } },
    },
    handler: (args) => args["text"] as string,
  });
  return sandbox;
}

describe("ToolCallSandbox gates", () => {
  test("allows a registered tool with valid arguments", async () => {
    const sandbox = echoSandbox();
    const result = await sandbox.execute("echo", { text: "hello" });
    assert.equal(result.ok, true);
    assert.equal(result.decision, "allow");
    assert.equal(result.output, "hello");
    assert.equal(result.truncated, false);
    assert.equal(result.outputBytes, 5);
  });

  test("denies unregistered tools without running anything", async () => {
    const sandbox = echoSandbox();
    const result = await sandbox.execute("shell", { command: "rm -rf /" });
    assert.equal(result.ok, false);
    assert.equal(result.decision, "deny");
    assert.equal(result.errorCode, "TOOL_NOT_ALLOWED");
    assert.equal(result.output, undefined);
  });

  test("denies invalid arguments with per-issue detail", async () => {
    const sandbox = echoSandbox();
    const missing = await sandbox.execute("echo", {});
    assert.equal(missing.decision, "deny");
    assert.equal(missing.errorCode, "INVALID_ARGUMENTS");
    assert.equal(missing.validationIssues?.[0]?.code, "REQUIRED");

    const extra = await sandbox.execute("echo", { text: "x", admin: true });
    assert.equal(extra.decision, "deny");
    assert.equal(extra.validationIssues?.[0]?.code, "ADDITIONAL_PROPERTY");

    const wrongType = await sandbox.execute("echo", { text: 42 });
    assert.equal(wrongType.decision, "deny");
    assert.equal(wrongType.validationIssues?.[0]?.code, "TYPE_MISMATCH");
  });

  test("times out a slow tool and aborts its signal", async () => {
    const sandbox = new ToolCallSandbox();
    let sawAbort = false;
    sandbox.register({
      name: "slow",
      description: "Waits until aborted.",
      inputSchema: { type: "object", additionalProperties: false, properties: {} },
      handler: (_args, ctx) =>
        new Promise((_resolve, reject) => {
          ctx.signal.addEventListener(
            "abort",
            () => {
              sawAbort = true;
              reject(new Error("aborted"));
            },
            { once: true },
          );
        }),
    });
    const result = await sandbox.execute("slow", {}, { timeoutMs: 30 });
    assert.equal(result.decision, "timeout");
    assert.equal(result.errorCode, "TIMEOUT");
    assert.equal(sawAbort, true);
    assert.equal(sandbox.activeCount, 0);
  });

  test("a tool that ignores the abort signal still gets a timeout verdict", async () => {
    const sandbox = new ToolCallSandbox();
    sandbox.register({
      name: "stubborn",
      description: "Sleeps 200ms regardless of the signal.",
      inputSchema: { type: "object", additionalProperties: false, properties: {} },
      handler: async () => {
        await new Promise((resolveDelay) => setTimeout(resolveDelay, 200));
        return "late";
      },
    });
    const result = await sandbox.execute("stubborn", {}, { timeoutMs: 30 });
    assert.equal(result.decision, "timeout");
    assert.equal(sandbox.activeCount, 0);
  });

  test("truncates oversized output to the byte cap and marks it", async () => {
    const sandbox = echoSandbox({ defaultMaxOutputBytes: 10 });
    const result = await sandbox.execute("echo", { text: "x".repeat(100) });
    assert.equal(result.decision, "allow");
    assert.equal(result.truncated, true);
    assert.equal(result.outputBytes, 100);
    assert.equal(result.output?.length, 10);
  });

  test("truncation respects multi-byte UTF-8 boundaries by byte count", async () => {
    const sandbox = echoSandbox({ defaultMaxOutputBytes: 6 });
    const result = await sandbox.execute("echo", { text: "éééé" }); // 2 bytes each, 8 total
    assert.equal(result.outputBytes, 8);
    assert.equal(result.truncated, true);
    assert.ok(Buffer.byteLength(result.output as string, "utf8") <= 6);
  });

  test("denies calls beyond the concurrency cap", async () => {
    const sandbox = new ToolCallSandbox({ maxConcurrent: 1 });
    let release: (() => void) | undefined;
    sandbox.register({
      name: "blocker",
      description: "Blocks until released.",
      inputSchema: { type: "object", additionalProperties: false, properties: {} },
      handler: () =>
        new Promise<string>((resolveBlock) => {
          release = () => resolveBlock("done");
        }),
    });
    const first = sandbox.execute("blocker", {});
    // Let the first call enter the handler.
    await new Promise((resolveTick) => setTimeout(resolveTick, 10));
    const second = await sandbox.execute("blocker", {});
    assert.equal(second.decision, "deny");
    assert.equal(second.errorCode, "CONCURRENCY_LIMIT");
    release?.();
    const firstResult = await first;
    assert.equal(firstResult.decision, "allow");
    assert.equal(firstResult.output, "done");
  });

  test("tool errors surface as error decisions with their code", async () => {
    const sandbox = new ToolCallSandbox();
    sandbox.register({
      name: "boom",
      description: "Always fails.",
      inputSchema: { type: "object", additionalProperties: false, properties: {} },
      handler: () => {
        throw new ToolError("UPSTREAM_DOWN", "upstream unavailable");
      },
    });
    const result = await sandbox.execute("boom", {});
    assert.equal(result.decision, "error");
    assert.equal(result.errorCode, "UPSTREAM_DOWN");
    assert.equal(result.errorMessage, "upstream unavailable");
  });

  test("non-serializable output is an error, not a crash", async () => {
    const sandbox = new ToolCallSandbox();
    sandbox.register({
      name: "circular",
      description: "Returns a circular object.",
      inputSchema: { type: "object", additionalProperties: false, properties: {} },
      handler: () => {
        const obj: Record<string, unknown> = {};
        obj["self"] = obj;
        return obj;
      },
    });
    const result = await sandbox.execute("circular", {});
    assert.equal(result.decision, "error");
    assert.equal(result.errorCode, "OUTPUT_NOT_SERIALIZABLE");
  });

  test("object output is JSON-serialized", async () => {
    const sandbox = new ToolCallSandbox();
    sandbox.register({
      name: "obj",
      description: "Returns an object.",
      inputSchema: { type: "object", additionalProperties: false, properties: {} },
      handler: () => ({ answer: 42 }),
    });
    const result = await sandbox.execute("obj", {});
    assert.equal(result.output, '{"answer":42}');
  });

  test("duplicate registration is rejected", () => {
    const sandbox = echoSandbox();
    assert.throws(
      () =>
        sandbox.register({
          name: "echo",
          description: "dupe",
          inputSchema: { type: "object" },
          handler: () => "",
        }),
      (err: unknown) => err instanceof ToolError && err.code === "DUPLICATE_TOOL",
    );
  });
});

describe("audit trail", () => {
  test("every call is audited with seq, hash, decision, and duration", async () => {
    const sandbox = echoSandbox();
    await sandbox.execute("echo", { text: "a" });
    await sandbox.execute("shell", { command: "ls" });
    await sandbox.execute("echo", {});
    const log = sandbox.auditLog();
    assert.equal(log.length, 3);
    assert.deepEqual(
      log.map((entry) => entry.seq),
      [1, 2, 3],
    );
    assert.deepEqual(
      log.map((entry) => entry.decision),
      ["allow", "deny", "deny"],
    );
    for (const entry of log) {
      assert.match(entry.argsHash, /^[0-9a-f]{64}$/);
      assert.ok(entry.timestamp.endsWith("Z"));
      assert.ok(entry.durationMs >= 0);
    }
    assert.equal(log[1]?.errorCode, "TOOL_NOT_ALLOWED");
    assert.equal(log[2]?.errorCode, "INVALID_ARGUMENTS");
  });

  test("argsHash is canonical: key order does not matter, values do", () => {
    assert.equal(hashArgs({ a: 1, b: 2 }), hashArgs({ b: 2, a: 1 }));
    assert.notEqual(hashArgs({ a: 1 }), hashArgs({ a: 2 }));
    assert.equal(hashArgs({ a: { y: 1, x: 2 } }), hashArgs({ a: { x: 2, y: 1 } }));
  });

  test("audit log is a bounded ring", async () => {
    const sandbox = echoSandbox({ auditCapacity: 3 });
    for (let i = 0; i < 5; i += 1) {
      await sandbox.execute("echo", { text: `call-${i}` });
    }
    const log = sandbox.auditLog();
    assert.equal(log.length, 3);
    assert.deepEqual(
      log.map((entry) => entry.seq),
      [3, 4, 5],
    );
  });

  test("audit NDJSON round-trips", async () => {
    const sandbox = echoSandbox();
    await sandbox.execute("echo", { text: "a" });
    await sandbox.execute("nope", {});
    const lines = sandbox.auditNdjson().split("\n");
    assert.equal(lines.length, 2);
    const parsed = lines.map((line) => JSON.parse(line) as { decision: string });
    assert.deepEqual(
      parsed.map((entry) => entry.decision),
      ["allow", "deny"],
    );
  });

  test("audit entries are defensive copies", async () => {
    const sandbox = echoSandbox();
    await sandbox.execute("echo", { text: "a" });
    const log = sandbox.auditLog();
    (log[0] as { decision: string }).decision = "tampered";
    assert.equal(sandbox.auditLog()[0]?.decision, "allow");
  });
});
