import assert from "node:assert/strict";
import { describe, test } from "node:test";
import {
  ToolCallSandbox,
  ToolError,
  backoffDelayMs,
  type Schema,
  type ToolDefinition,
} from "../src/index.js";

const schema: Schema = {
  type: "object",
  required: ["id"],
  additionalProperties: false,
  properties: { id: { type: "string" } },
};

/** Sandbox with recorded backoff sleeps: no test waits on real delays. */
function harness(options: ConstructorParameters<typeof ToolCallSandbox>[0] = {}) {
  const sleeps: number[] = [];
  const sandbox = new ToolCallSandbox({
    sleep: async (ms) => {
      sleeps.push(ms);
    },
    random: () => 0.5,
    ...options,
  });
  return { sandbox, sleeps };
}

function flakyTool(
  failuresBeforeSuccess: number,
  extra: Partial<ToolDefinition> = {},
): { tool: ToolDefinition; calls: () => number } {
  let calls = 0;
  return {
    calls: () => calls,
    tool: {
      name: "flaky",
      description: "Fails a fixed number of times, then succeeds.",
      capabilities: ["read"],
      idempotent: true,
      inputSchema: schema,
      handler: () => {
        calls += 1;
        if (calls <= failuresBeforeSuccess) {
          throw new ToolError("UPSTREAM_DOWN", `upstream down (call ${calls})`);
        }
        return `ok after ${calls} calls`;
      },
      ...extra,
    },
  };
}

describe("retry with backoff", () => {
  test("succeeds after transient failures; every attempt audited", async () => {
    const { sandbox, sleeps } = harness();
    const { tool, calls } = flakyTool(2, {
      resilience: {
        retry: { maxAttempts: 3, initialDelayMs: 10, backoffMultiplier: 2, jitter: "none" },
      },
    });
    sandbox.register(tool);
    const result = await sandbox.execute("flaky", { id: "a" });
    assert.equal(result.ok, true);
    assert.equal(result.output, "ok after 3 calls");
    assert.equal(calls(), 3);
    assert.deepEqual(sleeps, [10, 20]);
    assert.deepEqual(result.resilience, { attempts: 3, delaysMs: [10, 20] });
    const audit = sandbox.auditLog();
    assert.equal(audit.length, 3);
    assert.deepEqual(
      audit.map((entry) => entry.resilience?.attempt),
      [1, 2, 3],
    );
    assert.deepEqual(
      audit.map((entry) => entry.decision),
      ["error", "error", "allow"],
    );
    assert.equal(result.auditSeq, audit[2]?.seq);
  });

  test("attempts exhausted: delays capped at maxDelayMs, last error returned", async () => {
    const { sandbox, sleeps } = harness();
    const { tool, calls } = flakyTool(99, {
      resilience: {
        retry: {
          maxAttempts: 4,
          initialDelayMs: 100,
          maxDelayMs: 150,
          backoffMultiplier: 10,
          jitter: "none",
        },
      },
    });
    sandbox.register(tool);
    const result = await sandbox.execute("flaky", { id: "a" });
    assert.equal(result.ok, false);
    assert.equal(result.errorCode, "UPSTREAM_DOWN");
    assert.equal(calls(), 4);
    assert.deepEqual(sleeps, [100, 150, 150]);
    assert.equal(result.resilience?.attempts, 4);
    assert.equal(result.resilience?.stoppedReason, "attempts-exhausted");
  });

  test("full jitter draws uniformly under the cap (injected random)", async () => {
    const draws = [0, 1, 0.25];
    const { sandbox, sleeps } = harness({ random: () => draws.shift() ?? 0 });
    const { tool } = flakyTool(3, {
      resilience: {
        retry: { maxAttempts: 4, initialDelayMs: 100, backoffMultiplier: 2, jitter: "full" },
      },
    });
    sandbox.register(tool);
    const result = await sandbox.execute("flaky", { id: "a" });
    assert.equal(result.ok, true);
    // caps are 100, 200, 400; draws 0, 1, 0.25 scale them.
    assert.deepEqual(sleeps, [0, 200, 100]);
  });

  test("backoffDelayMs formula and jitter bounds", () => {
    const retry = {
      maxAttempts: 5,
      initialDelayMs: 50,
      maxDelayMs: 120,
      backoffMultiplier: 3,
      jitter: "none" as const,
    };
    assert.equal(backoffDelayMs(retry, 1, () => 0), 50);
    assert.equal(backoffDelayMs(retry, 2, () => 0), 120);
    assert.equal(backoffDelayMs({ ...retry, jitter: "full" }, 1, () => 2), 50);
    assert.equal(backoffDelayMs({ ...retry, jitter: "full" }, 1, () => -1), 0);
  });

  test("retryableErrorCodes filters: unlisted codes stop immediately", async () => {
    const { sandbox, sleeps } = harness();
    const { tool, calls } = flakyTool(99, {
      resilience: { retry: { maxAttempts: 5, retryableErrorCodes: ["RATE_LIMITED"] } },
    });
    sandbox.register(tool);
    const result = await sandbox.execute("flaky", { id: "a" });
    assert.equal(result.errorCode, "UPSTREAM_DOWN");
    assert.equal(calls(), 1);
    assert.deepEqual(sleeps, []);
    assert.equal(result.resilience?.stoppedReason, "non-retryable");
  });

  test("timeouts retry when TIMEOUT is listed", async () => {
    const { sandbox } = harness();
    let calls = 0;
    sandbox.register({
      name: "slow_then_fast",
      description: "Times out once, then answers.",
      capabilities: ["read"],
      idempotent: true,
      inputSchema: schema,
      timeoutMs: 20,
      resilience: { retry: { maxAttempts: 2, initialDelayMs: 1, retryableErrorCodes: ["TIMEOUT"] } },
      handler: async () => {
        calls += 1;
        if (calls === 1) await new Promise((resolve) => setTimeout(resolve, 200));
        return "fast now";
      },
    });
    const result = await sandbox.execute("slow_then_fast", { id: "a" });
    assert.equal(result.ok, true);
    assert.equal(calls, 2);
    assert.deepEqual(
      sandbox.auditLog().map((entry) => entry.decision),
      ["timeout", "allow"],
    );
  });

  test("non-serializable output is not retried by default", async () => {
    const { sandbox } = harness();
    let calls = 0;
    sandbox.register({
      name: "circular",
      description: "Returns a circular structure.",
      capabilities: ["read"],
      idempotent: true,
      inputSchema: schema,
      resilience: { retry: { maxAttempts: 3 } },
      handler: () => {
        calls += 1;
        const value: Record<string, unknown> = {};
        value["self"] = value;
        return value;
      },
    });
    const result = await sandbox.execute("circular", { id: "a" });
    assert.equal(result.errorCode, "OUTPUT_NOT_SERIALIZABLE");
    assert.equal(calls, 1);
    assert.equal(result.resilience?.stoppedReason, "non-retryable");
  });

  test("gate denials are never retried and never reach the handler", async () => {
    const { sandbox } = harness();
    const { tool, calls } = flakyTool(0, {
      resilience: { retry: { maxAttempts: 3 } },
    });
    sandbox.register(tool);
    const invalid = await sandbox.execute("flaky", { id: 42 });
    assert.equal(invalid.errorCode, "INVALID_ARGUMENTS");
    assert.equal(calls(), 0);
    assert.equal(sandbox.auditLog().length, 1);
  });

  test("each attempt charges the session budget; exhaustion ends retrying", async () => {
    const { sandbox } = harness();
    const { tool, calls } = flakyTool(99, {
      costUnits: 2,
      resilience: { retry: { maxAttempts: 5, initialDelayMs: 1, jitter: "none" } },
    });
    sandbox.register(tool);
    sandbox.openSession("run", { maxCalls: 2, maxCostUnits: 10 });
    const result = await sandbox.execute("flaky", { id: "a" }, { sessionId: "run" });
    assert.equal(result.errorCode, "BUDGET_EXHAUSTED");
    assert.equal(result.budgetDimension, "calls");
    assert.equal(calls(), 2);
    assert.equal(result.resilience?.attempts, 3);
    assert.equal(sandbox.budgetSnapshot("run")?.usedCalls, 2);
    assert.equal(sandbox.budgetSnapshot("run")?.usedCostUnits, 4);
  });

  test("concurrency slot is released during backoff", async () => {
    let releaseSleep: () => void = () => undefined;
    const sandbox = new ToolCallSandbox({
      maxConcurrent: 1,
      sleep: () =>
        new Promise<void>((resolve) => {
          releaseSleep = resolve;
        }),
    });
    const { tool } = flakyTool(1, {
      resilience: { retry: { maxAttempts: 2, initialDelayMs: 5, jitter: "none" } },
    });
    sandbox.register(tool);
    sandbox.register({
      name: "other",
      description: "Runs while flaky backs off.",
      capabilities: ["read"],
      inputSchema: schema,
      handler: () => "other ok",
    });
    const pending = sandbox.execute("flaky", { id: "a" });
    // Let the first attempt fail and enter backoff.
    await new Promise((resolve) => setTimeout(resolve, 10));
    const other = await sandbox.execute("other", { id: "b" });
    assert.equal(other.ok, true);
    releaseSleep();
    const result = await pending;
    assert.equal(result.ok, true);
    assert.equal(result.resilience?.attempts, 2);
  });

  test("registration refuses retry on a non-idempotent tool and bad configs", () => {
    const { sandbox } = harness();
    const base = flakyTool(0).tool;
    const { idempotent: _declared, ...undeclared } = base;
    assert.throws(
      () => sandbox.register({ ...undeclared, resilience: { retry: {} } }),
      (err: unknown) => err instanceof ToolError && err.code === "INVALID_TOOL",
    );
    const bad: Array<Partial<ToolDefinition>> = [
      { resilience: {} },
      { resilience: { retry: { maxAttempts: 0 } } },
      { resilience: { retry: { maxAttempts: 11 } } },
      { resilience: { retry: { backoffMultiplier: 0.5 } } },
      { resilience: { retry: { jitter: "partial" as never } } },
      { resilience: { retry: { retryableErrorCodes: [] } } },
      { resilience: { circuitBreaker: { failureThreshold: 0 } } },
      { resilience: { circuitBreaker: { resetTimeoutMs: -1 } } },
      { resilience: { retry: { maxAttempts: 2 }, bogus: true } as never },
    ];
    for (const extra of bad) {
      assert.throws(
        () => sandbox.register({ ...base, name: `bad-${Math.random()}`, ...extra }),
        (err: unknown) => err instanceof ToolError && err.code === "INVALID_TOOL",
      );
    }
  });

  test("listTools reports normalized resilience defaults", () => {
    const { sandbox } = harness();
    const { tool } = flakyTool(0, { resilience: { retry: {}, circuitBreaker: {} } });
    sandbox.register(tool);
    const listed = sandbox.listTools()[0];
    assert.equal(listed?.idempotent, true);
    assert.deepEqual(listed?.resilience, {
      retry: {
        maxAttempts: 3,
        initialDelayMs: 100,
        maxDelayMs: 5000,
        backoffMultiplier: 2,
        jitter: "full",
      },
      circuitBreaker: { failureThreshold: 5, resetTimeoutMs: 30000 },
    });
  });
});

describe("circuit breaker", () => {
  test("opens at threshold, fails fast with no handler run and no budget charge", async () => {
    let nowMs = 1_000_000;
    const { sandbox } = harness({ now: () => nowMs });
    const { tool, calls } = flakyTool(99, {
      resilience: { circuitBreaker: { failureThreshold: 2, resetTimeoutMs: 30_000 } },
    });
    sandbox.register(tool);
    sandbox.openSession("run", { maxCalls: 10 });
    await sandbox.execute("flaky", { id: "a" }, { sessionId: "run" });
    assert.equal(sandbox.circuitSnapshot("flaky")?.state, "closed");
    await sandbox.execute("flaky", { id: "a" }, { sessionId: "run" });
    const snapshot = sandbox.circuitSnapshot("flaky");
    assert.equal(snapshot?.state, "open");
    assert.equal(snapshot?.consecutiveFailures, 2);
    assert.equal(snapshot?.retryAfterMs, 30_000);

    nowMs += 10_000;
    const denied = await sandbox.execute("flaky", { id: "a" }, { sessionId: "run" });
    assert.equal(denied.decision, "deny");
    assert.equal(denied.errorCode, "CIRCUIT_OPEN");
    assert.match(denied.errorMessage ?? "", /retry after 20000ms/);
    assert.equal(calls(), 2);
    assert.equal(denied.resilience?.attempts, 0);
    assert.equal(sandbox.budgetSnapshot("run")?.usedCalls, 2);
    const audit = sandbox.auditLog();
    assert.equal(audit[audit.length - 1]?.resilience?.attempt, 0);
    assert.equal(audit[audit.length - 1]?.resilience?.circuitState, "open");
  });

  test("success resets the consecutive failure count", async () => {
    const { sandbox } = harness();
    let failing = true;
    let calls = 0;
    sandbox.register({
      name: "toggle",
      description: "Fails while the flag is set.",
      capabilities: ["read"],
      inputSchema: schema,
      resilience: { circuitBreaker: { failureThreshold: 2, resetTimeoutMs: 1000 } },
      handler: () => {
        calls += 1;
        if (failing) throw new ToolError("DOWN", "down");
        return "up";
      },
    });
    await sandbox.execute("toggle", { id: "a" });
    failing = false;
    await sandbox.execute("toggle", { id: "a" });
    failing = true;
    await sandbox.execute("toggle", { id: "a" });
    assert.equal(sandbox.circuitSnapshot("toggle")?.state, "closed");
    assert.equal(sandbox.circuitSnapshot("toggle")?.consecutiveFailures, 1);
    assert.equal(calls, 3);
  });

  test("half-open probe success closes; probe failure re-opens for a fresh window", async () => {
    let nowMs = 0;
    const { sandbox } = harness({ now: () => nowMs });
    let failing = true;
    sandbox.register({
      name: "toggle",
      description: "Fails while the flag is set.",
      capabilities: ["read"],
      inputSchema: schema,
      resilience: { circuitBreaker: { failureThreshold: 1, resetTimeoutMs: 1000 } },
      handler: () => {
        if (failing) throw new ToolError("DOWN", "down");
        return "up";
      },
    });
    await sandbox.execute("toggle", { id: "a" });
    assert.equal(sandbox.circuitSnapshot("toggle")?.state, "open");
    nowMs += 1000;
    assert.equal(sandbox.circuitSnapshot("toggle")?.state, "half-open");
    const probe = await sandbox.execute("toggle", { id: "a" });
    assert.equal(probe.errorCode, "DOWN");
    assert.equal(sandbox.circuitSnapshot("toggle")?.state, "open");
    assert.equal(sandbox.circuitSnapshot("toggle")?.retryAfterMs, 1000);
    nowMs += 999;
    const denied = await sandbox.execute("toggle", { id: "a" });
    assert.equal(denied.errorCode, "CIRCUIT_OPEN");
    nowMs += 1;
    failing = false;
    const healed = await sandbox.execute("toggle", { id: "a" });
    assert.equal(healed.ok, true);
    assert.equal(sandbox.circuitSnapshot("toggle")?.state, "closed");
    assert.equal(sandbox.circuitSnapshot("toggle")?.consecutiveFailures, 0);
  });

  test("only one half-open probe runs at a time", async () => {
    let nowMs = 0;
    const { sandbox } = harness({ now: () => nowMs });
    let release: (value: string) => void = () => undefined;
    let mode: "fail" | "block" = "fail";
    sandbox.register({
      name: "toggle",
      description: "Fails, then blocks as the probe.",
      capabilities: ["read"],
      inputSchema: schema,
      resilience: { circuitBreaker: { failureThreshold: 1, resetTimeoutMs: 1000 } },
      handler: () => {
        if (mode === "fail") throw new ToolError("DOWN", "down");
        return new Promise<string>((resolve) => {
          release = resolve;
        });
      },
    });
    await sandbox.execute("toggle", { id: "a" });
    nowMs += 1000;
    mode = "block";
    const probe = sandbox.execute("toggle", { id: "a" });
    await new Promise((resolve) => setTimeout(resolve, 10));
    assert.equal(sandbox.circuitSnapshot("toggle")?.probeInFlight, true);
    const concurrent = await sandbox.execute("toggle", { id: "a" });
    assert.equal(concurrent.errorCode, "CIRCUIT_OPEN");
    assert.match(concurrent.errorMessage ?? "", /probe call is already in flight/);
    release("up");
    const probeResult = await probe;
    assert.equal(probeResult.ok, true);
    assert.equal(sandbox.circuitSnapshot("toggle")?.state, "closed");
  });

  test("a probe denied by approval does not consume the probe slot", async () => {
    let nowMs = 0;
    let approve = true;
    const { sandbox } = harness({
      now: () => nowMs,
      approver: () => approve,
    });
    let failing = true;
    sandbox.register({
      name: "guarded_toggle",
      description: "Destructive toggle behind approval and a breaker.",
      capabilities: ["destructive"],
      inputSchema: schema,
      resilience: { circuitBreaker: { failureThreshold: 1, resetTimeoutMs: 1000 } },
      handler: () => {
        if (failing) throw new ToolError("DOWN", "down");
        return "up";
      },
    });
    await sandbox.execute("guarded_toggle", { id: "a" });
    assert.equal(sandbox.circuitSnapshot("guarded_toggle")?.state, "open");
    nowMs += 1000;
    approve = false;
    const refused = await sandbox.execute("guarded_toggle", { id: "a" });
    assert.equal(refused.errorCode, "APPROVAL_DENIED");
    assert.equal(sandbox.circuitSnapshot("guarded_toggle")?.state, "half-open");
    assert.equal(sandbox.circuitSnapshot("guarded_toggle")?.probeInFlight, false);
    approve = true;
    failing = false;
    const healed = await sandbox.execute("guarded_toggle", { id: "a" });
    assert.equal(healed.ok, true);
    assert.equal(sandbox.circuitSnapshot("guarded_toggle")?.state, "closed");
  });

  test("breaker tripping mid-retry stops retrying with circuit-open", async () => {
    const { sandbox, sleeps } = harness();
    const { tool, calls } = flakyTool(99, {
      resilience: {
        retry: { maxAttempts: 5, initialDelayMs: 1, jitter: "none" },
        circuitBreaker: { failureThreshold: 2, resetTimeoutMs: 1000 },
      },
    });
    sandbox.register(tool);
    const result = await sandbox.execute("flaky", { id: "a" });
    assert.equal(result.errorCode, "UPSTREAM_DOWN");
    assert.equal(calls(), 2);
    assert.deepEqual(sleeps, [1]);
    assert.equal(result.resilience?.attempts, 2);
    assert.equal(result.resilience?.stoppedReason, "circuit-open");
    assert.equal(result.resilience?.circuit?.state, "open");
  });

  test("resetCircuit closes manually; unknown tools have no snapshot", async () => {
    const { sandbox } = harness();
    const { tool } = flakyTool(99, {
      resilience: { circuitBreaker: { failureThreshold: 1, resetTimeoutMs: 60_000 } },
    });
    sandbox.register(tool);
    await sandbox.execute("flaky", { id: "a" });
    assert.equal(sandbox.circuitSnapshot("flaky")?.state, "open");
    const reset = sandbox.resetCircuit("flaky");
    assert.equal(reset?.state, "closed");
    assert.equal(reset?.consecutiveFailures, 0);
    assert.equal(sandbox.circuitSnapshot("nope"), undefined);
    assert.equal(sandbox.resetCircuit("nope"), undefined);
  });

  test("plan previews an open breaker without consuming the probe", async () => {
    let nowMs = 0;
    const { sandbox } = harness({ now: () => nowMs });
    const { tool, calls } = flakyTool(1, {
      resilience: {
        retry: { maxAttempts: 3 },
        circuitBreaker: { failureThreshold: 1, resetTimeoutMs: 1000 },
      },
    });
    sandbox.register(tool);
    // One real failure opens the breaker (retry stops at the trip).
    await sandbox.execute("flaky", { id: "a" });
    assert.equal(calls(), 1);
    const openPlan = sandbox.plan([{ tool: "flaky", args: { id: "a" } }]);
    assert.equal(openPlan.entries[0]?.verdict, "deny");
    assert.equal(openPlan.entries[0]?.errorCode, "CIRCUIT_OPEN");
    assert.equal(openPlan.entries[0]?.circuit?.state, "open");
    assert.equal(openPlan.entries[0]?.estimated.calls, 0);
    assert.equal(calls(), 1);

    nowMs += 1000;
    const probePlan = sandbox.plan([{ tool: "flaky", args: { id: "a" } }]);
    assert.equal(probePlan.entries[0]?.verdict, "allow");
    assert.match(probePlan.entries[0]?.reason ?? "", /half-open/);
    assert.match(probePlan.entries[0]?.reason ?? "", /up to 3 attempts/);
    assert.equal(sandbox.circuitSnapshot("flaky")?.probeInFlight, false);
    // The probe is still available for the real execution.
    const healed = await sandbox.execute("flaky", { id: "a" });
    assert.equal(healed.ok, true);
    assert.equal(sandbox.circuitSnapshot("flaky")?.state, "closed");
  });
});
