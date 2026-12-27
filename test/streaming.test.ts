import assert from "node:assert/strict";
import { describe, test } from "node:test";
import {
  STREAM_REDACTION_WINDOW_CHARS,
  ToolCallSandbox,
  ToolError,
  type StreamChunk,
  type ToolHandler,
} from "../src/sandbox.js";

function rig(
  handler: ToolHandler,
  options: ConstructorParameters<typeof ToolCallSandbox>[0] = {},
  toolOptions: { redaction?: "strict" | "off"; maxOutputBytes?: number } = {},
): ToolCallSandbox {
  const sandbox = new ToolCallSandbox(options);
  sandbox.register({
    name: "stream_tool",
    description: "Streaming test tool.",
    capabilities: ["read"],
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
    ...toolOptions,
    handler,
  });
  return sandbox;
}

async function* chunksOf(parts: string[]): AsyncGenerator<string> {
  for (const part of parts) yield part;
}

describe("streaming tool output", () => {
  test("delivers slices in order via executeStream and collects the same text", async () => {
    const sandbox = rig(() => chunksOf(["alpha ", "beta ", "gamma"]));
    const seen: StreamChunk[] = [];
    let doneOutput: string | undefined;
    for await (const event of sandbox.executeStream("stream_tool", {})) {
      if (event.type === "chunk") seen.push(event.chunk);
      else doneOutput = event.result.output;
    }
    assert.deepEqual(
      seen.map((chunk) => chunk.text),
      ["alpha ", "beta ", "gamma"],
    );
    assert.deepEqual(
      seen.map((chunk) => chunk.index),
      [0, 1, 2],
    );
    assert.equal(seen.map((chunk) => chunk.text).join(""), "alpha beta gamma");
    assert.equal(doneOutput, "alpha beta gamma");
    const audit = sandbox.auditLog().at(-1);
    assert.equal(audit?.stream?.sourceChunks, 3);
    assert.equal(audit?.stream?.deliveredChunks, 3);
    assert.equal(audit?.stream?.deliveredBytes, Buffer.byteLength("alpha beta gamma"));
    assert.equal(audit?.stream?.cutoff, undefined);
  });

  test("onChunk receives the same slices execute collects", async () => {
    const sandbox = rig(() => chunksOf(["one ", "two ", "three"]));
    const seen: string[] = [];
    const result = await sandbox.execute(
      "stream_tool",
      {},
      { onChunk: (chunk) => void seen.push(chunk.text) },
    );
    assert.equal(result.ok, true);
    assert.equal(seen.join(""), result.output);
    assert.equal(result.stream?.deliveredBytes, result.outputBytes);
  });

  test("a secret split across chunks is redacted whole, never in fragments", async () => {
    const sandbox = rig(() =>
      chunksOf(["config api_key=sk-1234567890", "abcdefghij done\n"]),
    );
    const seen: string[] = [];
    const result = await sandbox.execute(
      "stream_tool",
      {},
      { onChunk: (chunk) => void seen.push(chunk.text) },
    );
    assert.equal(result.ok, true);
    for (const slice of seen) {
      assert.ok(!slice.includes("sk-1234"), `slice leaked secret head: ${slice}`);
      assert.ok(!slice.includes("abcdefghij"), `slice leaked secret tail: ${slice}`);
    }
    assert.ok(result.output?.includes("[REDACTED:api-key]"));
    assert.equal(result.redactions.total, 1);
  });

  test("a shape-complete secret head does not placeholder early and leak its tail", async () => {
    // The first chunk alone already matches the sk- shape (20 chars);
    // redacting it before the tail arrives would deliver the tail
    // fragment raw after the placeholder.
    const sandbox = rig(() =>
      chunksOf(["key sk-abcdefghijklmnopqrst", "uvwxyz123456 done "]),
    );
    const result = await sandbox.execute("stream_tool", {});
    assert.equal(result.ok, true);
    assert.ok(!result.output?.includes("uvwxyz123456"));
    assert.ok(!result.output?.includes("sk-abcdefghij"));
    assert.ok(result.output?.includes("[REDACTED:api-key]"));
    assert.equal(result.redactions.total, 1);
  });

  test("Bearer tokens and PEM blocks split across chunks are scrubbed", async () => {
    const bearer = rig(() => chunksOf(["auth Bearer abcdef", "ghijklmnop rest "]));
    const bearerResult = await bearer.execute("stream_tool", {});
    assert.ok(!bearerResult.output?.includes("abcdef"));
    assert.ok(!bearerResult.output?.includes("ghijklmnop"));
    assert.ok(bearerResult.output?.includes("Bearer [REDACTED:bearer-token]"));

    const pem = rig(() =>
      chunksOf([
        "cert -----BEGIN RSA PRIVATE KEY-----\nMIIBsecretbody",
        "morebody\n-----END RSA PRIVATE KEY-----\nafter ",
      ]),
    );
    const pemResult = await pem.execute("stream_tool", {});
    assert.ok(!pemResult.output?.includes("MIIBsecretbody"));
    assert.ok(!pemResult.output?.includes("morebody"));
    assert.ok(pemResult.output?.includes("[REDACTED:private-key]"));
    assert.ok(pemResult.output?.includes("after"));
    assert.equal(pemResult.redactions.byCategory["private-key"], 1);
  });

  test("landing exactly on the session byte budget at end-of-stream succeeds", async () => {
    const sandbox = rig(() => chunksOf(["0123 ", "56789"]));
    sandbox.openSession("s", { maxOutputBytes: 10 });
    const result = await sandbox.execute("stream_tool", {}, { sessionId: "s" });
    assert.equal(result.ok, true);
    assert.equal(result.output, "0123 56789");
    assert.equal(result.budget?.usedOutputBytes, 10);
    assert.equal(result.budget?.remainingOutputBytes, 0);
    const next = await sandbox.execute("stream_tool", {}, { sessionId: "s" });
    assert.equal(next.errorCode, "BUDGET_EXHAUSTED");
    assert.equal(next.budgetDimension, "outputBytes");
  });

  test("budget exhaustion mid-stream cuts off by name and closes the iterator", async () => {
    let closed = false;
    async function* gen(): AsyncGenerator<string> {
      try {
        yield "0123 ";
        yield "56789";
        yield "more ";
        yield "never ";
      } finally {
        closed = true;
      }
    }
    const sandbox = rig(() => gen());
    sandbox.openSession("s", { maxOutputBytes: 10 });
    const seen: string[] = [];
    const result = await sandbox.execute(
      "stream_tool",
      {},
      { sessionId: "s", onChunk: (chunk) => void seen.push(chunk.text) },
    );
    assert.equal(result.ok, false);
    assert.equal(result.errorCode, "STREAM_BUDGET_EXHAUSTED");
    assert.equal(result.output, "0123 56789");
    assert.equal(seen.join(""), "0123 56789");
    assert.equal(closed, true, "iterator return() must run on budget cutoff");
    assert.equal(result.stream?.cutoff, "budget");
    assert.equal(result.stream?.deliveredBytes, 10);
    assert.equal(result.budget?.usedOutputBytes, 10);
    const audit = sandbox.auditLog().at(-1);
    assert.equal(audit?.errorCode, "STREAM_BUDGET_EXHAUSTED");
    assert.equal(audit?.stream?.deliveredBytes, 10);
    assert.equal(audit?.budget?.chargedOutputBytes, 10);
  });

  test("a slice crossing the cap is delivered up to the cap, then cut off", async () => {
    const sandbox = rig(() => chunksOf(["0123456789 "]));
    const result = await sandbox.execute("stream_tool", {}, { maxOutputBytes: 8 });
    assert.equal(result.ok, false);
    assert.equal(result.errorCode, "STREAM_BUDGET_EXHAUSTED");
    assert.equal(result.output, "01234567");
    assert.equal(result.outputBytes, 8);
    assert.equal(result.truncated, true);
  });

  test("budget slicing never splits a multi-byte code point", async () => {
    const sandbox = rig(() => chunksOf(["éééé "]));
    const result = await sandbox.execute("stream_tool", {}, { maxOutputBytes: 5 });
    assert.equal(result.errorCode, "STREAM_BUDGET_EXHAUSTED");
    assert.equal(result.output, "éé");
    assert.equal(result.outputBytes, 4);
  });

  test("timeout closes the stream and reports the delivered prefix", async () => {
    let returnCalled = false;
    let calls = 0;
    const iterable: AsyncIterable<string> = {
      [Symbol.asyncIterator]() {
        return {
          next(): Promise<IteratorResult<string>> {
            calls += 1;
            if (calls === 1) return Promise.resolve({ done: false, value: "hello " });
            return new Promise<IteratorResult<string>>(() => undefined);
          },
          return(): Promise<IteratorResult<string>> {
            returnCalled = true;
            return Promise.resolve({ done: true, value: undefined });
          },
        };
      },
    };
    const sandbox = rig(() => iterable);
    const result = await sandbox.execute("stream_tool", {}, { timeoutMs: 50 });
    assert.equal(result.decision, "timeout");
    assert.equal(result.errorCode, "TIMEOUT");
    assert.equal(result.output, "hello ");
    assert.equal(returnCalled, true, "iterator return() must be called on timeout");
    assert.equal(result.stream?.cutoff, "timeout");
    assert.equal(result.stream?.deliveredBytes, 6);
  });

  test("caller cancellation closes the stream with delivered bytes charged", async () => {
    let returnCalled = false;
    let calls = 0;
    const iterable: AsyncIterable<string> = {
      [Symbol.asyncIterator]() {
        return {
          next(): Promise<IteratorResult<string>> {
            calls += 1;
            if (calls === 1) return Promise.resolve({ done: false, value: "one " });
            return new Promise<IteratorResult<string>>(() => undefined);
          },
          return(): Promise<IteratorResult<string>> {
            returnCalled = true;
            return Promise.resolve({ done: true, value: undefined });
          },
        };
      },
    };
    const sandbox = rig(() => iterable);
    sandbox.openSession("s", { maxOutputBytes: 100 });
    const controller = new AbortController();
    const result = await sandbox.execute(
      "stream_tool",
      {},
      {
        sessionId: "s",
        signal: controller.signal,
        onChunk: () => controller.abort(),
      },
    );
    assert.equal(result.errorCode, "CANCELLED");
    assert.equal(result.output, "one ");
    assert.equal(returnCalled, true);
    assert.equal(result.stream?.cutoff, "cancelled");
    assert.equal(result.budget?.usedOutputBytes, 4);
  });

  test("breaking out of executeStream cancels and audits the cancellation", async () => {
    let closed = false;
    async function* gen(): AsyncGenerator<string> {
      try {
        yield "first ";
        await new Promise((resolve) => setTimeout(resolve, 10));
        yield "second ";
      } finally {
        closed = true;
      }
    }
    const sandbox = rig(() => gen());
    for await (const event of sandbox.executeStream("stream_tool", {})) {
      if (event.type === "chunk") break;
    }
    assert.equal(closed, true);
    const audit = sandbox.auditLog().at(-1);
    assert.equal(audit?.errorCode, "CANCELLED");
    assert.equal(audit?.stream?.cutoff, "cancelled");
    assert.equal(audit?.stream?.deliveredBytes, Buffer.byteLength("first "));
  });

  test("an already-aborted signal fails before the handler and charges nothing", async () => {
    let handlerCalls = 0;
    const sandbox = rig(() => {
      handlerCalls += 1;
      return chunksOf(["x "]);
    });
    sandbox.openSession("s", { maxCalls: 5, maxOutputBytes: 100 });
    const controller = new AbortController();
    controller.abort();
    const result = await sandbox.execute(
      "stream_tool",
      {},
      { sessionId: "s", signal: controller.signal },
    );
    assert.equal(result.errorCode, "CANCELLED");
    assert.equal(handlerCalls, 0);
    assert.equal(result.budget?.usedCalls, 0);
    assert.equal(result.budget?.usedOutputBytes, 0);
  });

  test("handler error mid-stream keeps the delivered prefix and its error code", async () => {
    async function* gen(): AsyncGenerator<string> {
      yield "partial ";
      throw new ToolError("UPSTREAM_DOWN", "upstream went away");
    }
    const sandbox = rig(() => gen());
    const result = await sandbox.execute("stream_tool", {});
    assert.equal(result.ok, false);
    assert.equal(result.decision, "error");
    assert.equal(result.errorCode, "UPSTREAM_DOWN");
    assert.equal(result.output, "partial ");
    assert.equal(result.stream?.cutoff, "error");
    assert.equal(result.stream?.deliveredBytes, 8);
  });

  test("a non-string chunk fails closed by name", async () => {
    async function* gen(): AsyncGenerator<unknown> {
      yield "ok ";
      yield 42;
    }
    const sandbox = rig(() => gen());
    const result = await sandbox.execute("stream_tool", {});
    assert.equal(result.errorCode, "STREAM_CHUNK_NOT_STRING");
    assert.equal(result.output, "ok ");
    assert.equal(result.stream?.cutoff, "error");
  });

  test("a throwing onChunk consumer stops the stream", async () => {
    let closed = false;
    async function* gen(): AsyncGenerator<string> {
      try {
        yield "first ";
        yield "second ";
      } finally {
        closed = true;
      }
    }
    const sandbox = rig(() => gen());
    const result = await sandbox.execute(
      "stream_tool",
      {},
      {
        onChunk: () => {
          throw new Error("consumer gone");
        },
      },
    );
    assert.equal(result.errorCode, "STREAM_CONSUMER_ERROR");
    assert.equal(result.output, "first ");
    assert.equal(closed, true);
  });

  test("audit, result, budget, and delivered slices recompute to the same bytes", async () => {
    const sandbox = rig(() => chunksOf(["alpha ", "bé ", "gamma"]));
    sandbox.openSession("s", { maxOutputBytes: 1_000 });
    const seen: StreamChunk[] = [];
    const result = await sandbox.execute(
      "stream_tool",
      {},
      { sessionId: "s", onChunk: (chunk) => void seen.push(chunk) },
    );
    const sliceBytes = seen.reduce((sum, chunk) => sum + chunk.bytes, 0);
    assert.equal(sliceBytes, result.outputBytes);
    assert.equal(seen.at(-1)?.cumulativeBytes, result.outputBytes);
    assert.equal(result.stream?.deliveredBytes, result.outputBytes);
    assert.equal(result.budget?.usedOutputBytes, result.outputBytes);
    const audit = sandbox.auditLog().at(-1);
    assert.equal(audit?.outputBytes, result.outputBytes);
    assert.equal(audit?.budget?.chargedOutputBytes, result.outputBytes);
    assert.equal(audit?.stream?.deliveredChunks, seen.length);
  });

  test("redaction off streams chunks through unscrubbed and undelayed", async () => {
    const sandbox = rig(() => chunksOf(["api_key=sk-1234567890", "abcdefghij "]), {}, {
      redaction: "off",
    });
    const seen: string[] = [];
    const result = await sandbox.execute(
      "stream_tool",
      {},
      { onChunk: (chunk) => void seen.push(chunk.text) },
    );
    assert.equal(result.ok, true);
    assert.deepEqual(seen, ["api_key=sk-1234567890", "abcdefghij "]);
    assert.equal(result.redactions.mode, "off");
    assert.equal(result.redactions.total, 0);
  });

  test("the redaction holdback window is pinned at 256 chars", async () => {
    assert.equal(STREAM_REDACTION_WINDOW_CHARS, 256);
    // A single 300-char token run: only the part beyond the window
    // may be released before the stream ends.
    const sandbox = rig(() => chunksOf(["x".repeat(300), " end"]));
    const seen: string[] = [];
    const result = await sandbox.execute(
      "stream_tool",
      {},
      { onChunk: (chunk) => void seen.push(chunk.text) },
    );
    assert.equal(result.ok, true);
    assert.equal(seen[0]?.length, 300 - STREAM_REDACTION_WINDOW_CHARS);
    assert.equal(seen.join(""), `${"x".repeat(300)} end`);
  });

  test("an empty stream succeeds with zero accounting", async () => {
    const sandbox = rig(() => chunksOf([]));
    const result = await sandbox.execute("stream_tool", {});
    assert.equal(result.ok, true);
    assert.equal(result.output, "");
    assert.deepEqual(result.stream, {
      sourceChunks: 0,
      deliveredChunks: 0,
      deliveredBytes: 0,
    });
  });

  test("non-streaming handlers are unchanged and surface as one chunk", async () => {
    const sandbox = rig(() => "plain output");
    const direct = await sandbox.execute("stream_tool", {});
    assert.equal(direct.ok, true);
    assert.equal(direct.output, "plain output");
    assert.equal(direct.stream, undefined);

    const events: string[] = [];
    for await (const event of sandbox.executeStream("stream_tool", {})) {
      events.push(event.type === "chunk" ? `chunk:${event.chunk.text}` : "done");
    }
    assert.deepEqual(events, ["chunk:plain output", "done"]);
  });
});
