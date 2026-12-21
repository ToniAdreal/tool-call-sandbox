import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { ToolCallSandbox, ToolError } from "../src/sandbox.js";

interface Rig {
  sandbox: ToolCallSandbox;
  calls: () => number;
}

function rig(
  options: ConstructorParameters<typeof ToolCallSandbox>[0] = {},
  echoCostUnits?: number,
): Rig {
  const sandbox = new ToolCallSandbox(options);
  let handlerCalls = 0;
  sandbox.register({
    name: "echo",
    description: "Echoes text back.",
    inputSchema: {
      type: "object",
      required: ["text"],
      additionalProperties: false,
      properties: { text: { type: "string", maxLength: 100_000 } },
    },
    ...(echoCostUnits !== undefined ? { costUnits: echoCostUnits } : {}),
    handler: (args) => {
      handlerCalls += 1;
      return args["text"] as string;
    },
  });
  return { sandbox, calls: () => handlerCalls };
}

describe("session budgets", () => {
  test("calls dimension denies before execution once the quota is spent", async () => {
    const { sandbox, calls } = rig();
    sandbox.openSession("s", { maxCalls: 2 });
    const first = await sandbox.execute("echo", { text: "a" }, { sessionId: "s" });
    const second = await sandbox.execute("echo", { text: "b" }, { sessionId: "s" });
    assert.equal(first.decision, "allow");
    assert.equal(second.decision, "allow");
    const third = await sandbox.execute("echo", { text: "c" }, { sessionId: "s" });
    assert.equal(third.ok, false);
    assert.equal(third.decision, "deny");
    assert.equal(third.errorCode, "BUDGET_EXHAUSTED");
    assert.equal(third.budgetDimension, "calls");
    assert.match(third.errorMessage ?? "", /call budget exhausted \(2\/2/);
    assert.equal(calls(), 2, "over-budget call must not run its handler");
    assert.equal(third.budget?.usedCalls, 2);
    assert.equal(third.budget?.remainingCalls, 0);
  });

  test("a call landing exactly on the call limit is allowed", async () => {
    const { sandbox, calls } = rig();
    sandbox.openSession("s", { maxCalls: 1 });
    const only = await sandbox.execute("echo", { text: "x" }, { sessionId: "s" });
    assert.equal(only.decision, "allow");
    assert.equal(only.budget?.remainingCalls, 0);
    const next = await sandbox.execute("echo", { text: "y" }, { sessionId: "s" });
    assert.equal(next.errorCode, "BUDGET_EXHAUSTED");
    assert.equal(calls(), 1);
  });

  test("cost dimension uses the tool's declared costUnits and names itself", async () => {
    const { sandbox, calls } = rig({}, 3);
    sandbox.openSession("s", { maxCostUnits: 7 });
    await sandbox.execute("echo", { text: "a" }, { sessionId: "s" });
    const second = await sandbox.execute("echo", { text: "b" }, { sessionId: "s" });
    assert.equal(second.budget?.usedCostUnits, 6);
    assert.equal(second.budget?.remainingCostUnits, 1);
    const third = await sandbox.execute("echo", { text: "c" }, { sessionId: "s" });
    assert.equal(third.errorCode, "BUDGET_EXHAUSTED");
    assert.equal(third.budgetDimension, "costUnits");
    assert.match(third.errorMessage ?? "", /cost budget exhausted \(6 \+ 3 would exceed 7/);
    assert.equal(calls(), 2);
  });

  test("cost landing exactly on the limit is allowed; undeclared cost defaults to 1", async () => {
    const { sandbox } = rig();
    sandbox.openSession("s", { maxCostUnits: 2 });
    const first = await sandbox.execute("echo", { text: "a" }, { sessionId: "s" });
    const second = await sandbox.execute("echo", { text: "b" }, { sessionId: "s" });
    assert.equal(first.budget?.usedCostUnits, 1);
    assert.equal(second.decision, "allow");
    assert.equal(second.budget?.remainingCostUnits, 0);
    const third = await sandbox.execute("echo", { text: "c" }, { sessionId: "s" });
    assert.equal(third.budgetDimension, "costUnits");
    assert.deepEqual(
      sandbox.listTools().map((tool) => tool.costUnits),
      [1],
    );
  });

  test("a zero-cost tool is never denied by a zero cost budget", async () => {
    const { sandbox, calls } = rig({}, 0);
    sandbox.openSession("s", { maxCostUnits: 0 });
    const result = await sandbox.execute("echo", { text: "free" }, { sessionId: "s" });
    assert.equal(result.decision, "allow");
    assert.equal(result.budget?.usedCostUnits, 0);
    assert.equal(calls(), 1);
  });

  test("byte budget is a hard cumulative cap: crossing output truncates to the allowance, then denies", async () => {
    const { sandbox, calls } = rig();
    sandbox.openSession("s", { maxOutputBytes: 10 });
    const first = await sandbox.execute("echo", { text: "123456" }, { sessionId: "s" });
    assert.equal(first.decision, "allow");
    assert.equal(first.truncated, false);
    assert.equal(first.budget?.usedOutputBytes, 6);

    const crossing = await sandbox.execute("echo", { text: "abcdef" }, { sessionId: "s" });
    assert.equal(crossing.decision, "allow");
    assert.equal(crossing.outputBytes, 6, "full output length still reported");
    assert.equal(crossing.output, "abcd", "delivered output tightened to remaining allowance");
    assert.equal(crossing.truncated, true);
    assert.equal(crossing.budget?.usedOutputBytes, 10);
    assert.equal(crossing.budget?.remainingOutputBytes, 0);

    const denied = await sandbox.execute("echo", { text: "z" }, { sessionId: "s" });
    assert.equal(denied.errorCode, "BUDGET_EXHAUSTED");
    assert.equal(denied.budgetDimension, "outputBytes");
    assert.match(denied.errorMessage ?? "", /output byte budget exhausted \(10\/10/);
    assert.equal(calls(), 2, "byte-exhausted call must not run its handler");
  });

  test("output landing exactly on the byte limit is delivered untruncated", async () => {
    const { sandbox } = rig();
    sandbox.openSession("s", { maxOutputBytes: 5 });
    const result = await sandbox.execute("echo", { text: "12345" }, { sessionId: "s" });
    assert.equal(result.decision, "allow");
    assert.equal(result.truncated, false);
    assert.equal(result.output, "12345");
    assert.equal(result.budget?.remainingOutputBytes, 0);
  });

  test("sessions are isolated: exhausting one leaves the other untouched", async () => {
    const { sandbox } = rig();
    sandbox.openSession("a", { maxCalls: 1 });
    sandbox.openSession("b", { maxCalls: 1 });
    await sandbox.execute("echo", { text: "a1" }, { sessionId: "a" });
    const deniedA = await sandbox.execute("echo", { text: "a2" }, { sessionId: "a" });
    assert.equal(deniedA.errorCode, "BUDGET_EXHAUSTED");
    const allowedB = await sandbox.execute("echo", { text: "b1" }, { sessionId: "b" });
    assert.equal(allowedB.decision, "allow");
    assert.equal(sandbox.budgetSnapshot("a")?.usedCalls, 1);
    assert.equal(sandbox.budgetSnapshot("b")?.usedCalls, 1);
    // Sessionless calls are unbudgeted and unaffected by either session.
    const sessionless = await sandbox.execute("echo", { text: "free" });
    assert.equal(sessionless.decision, "allow");
    assert.equal(sessionless.budget, undefined);
  });

  test("resetSession zeroes usage and reopens the quota", async () => {
    const { sandbox, calls } = rig();
    sandbox.openSession("s", { maxCalls: 1, maxOutputBytes: 3 });
    await sandbox.execute("echo", { text: "abc" }, { sessionId: "s" });
    const denied = await sandbox.execute("echo", { text: "d" }, { sessionId: "s" });
    assert.equal(denied.errorCode, "BUDGET_EXHAUSTED");
    const reset = sandbox.resetSession("s");
    assert.equal(reset.usedCalls, 0);
    assert.equal(reset.usedOutputBytes, 0);
    assert.equal(reset.remainingCalls, 1);
    const again = await sandbox.execute("echo", { text: "xyz" }, { sessionId: "s" });
    assert.equal(again.decision, "allow");
    assert.equal(again.output, "xyz");
    assert.equal(calls(), 2);
  });

  test("executing in an unopened session denies without running the handler", async () => {
    const { sandbox, calls } = rig();
    const result = await sandbox.execute("echo", { text: "x" }, { sessionId: "ghost" });
    assert.equal(result.decision, "deny");
    assert.equal(result.errorCode, "SESSION_NOT_FOUND");
    assert.equal(result.sessionId, "ghost");
    assert.equal(calls(), 0);
    assert.equal(sandbox.budgetSnapshot("ghost"), undefined);
    const audit = sandbox.auditLog();
    assert.equal(audit[0]?.sessionId, "ghost");
    assert.equal(audit[0]?.budget, undefined);
  });

  test("denied-before-execution calls charge nothing", async () => {
    const { sandbox } = rig({}, 5);
    sandbox.openSession("s", { maxCalls: 1, maxCostUnits: 5 });
    const badArgs = await sandbox.execute("echo", {}, { sessionId: "s" });
    assert.equal(badArgs.errorCode, "INVALID_ARGUMENTS");
    assert.equal(badArgs.budget?.usedCalls, 0);
    assert.equal(badArgs.budget?.usedCostUnits, 0);
    const badTool = await sandbox.execute("shell", {}, { sessionId: "s" });
    assert.equal(badTool.errorCode, "TOOL_NOT_ALLOWED");
    assert.equal(badTool.budget?.usedCalls, 0);
    const real = await sandbox.execute("echo", { text: "ok" }, { sessionId: "s" });
    assert.equal(real.decision, "allow", "quota survived the two denials");
    assert.equal(real.budget?.usedCostUnits, 5);
  });

  test("error and timeout executions charge calls and cost but no bytes", async () => {
    const sandbox = new ToolCallSandbox();
    sandbox.register({
      name: "boom",
      description: "Always fails.",
      inputSchema: { type: "object", additionalProperties: false, properties: {} },
      costUnits: 2,
      handler: () => {
        throw new ToolError("UPSTREAM_DOWN", "upstream unavailable");
      },
    });
    sandbox.register({
      name: "slow",
      description: "Waits until aborted.",
      inputSchema: { type: "object", additionalProperties: false, properties: {} },
      costUnits: 3,
      handler: (_args, ctx) =>
        new Promise((_resolve, reject) => {
          ctx.signal.addEventListener("abort", () => reject(new Error("aborted")), {
            once: true,
          });
        }),
    });
    sandbox.openSession("s", { maxCalls: 10, maxCostUnits: 10, maxOutputBytes: 100 });
    const failed = await sandbox.execute("boom", {}, { sessionId: "s" });
    assert.equal(failed.decision, "error");
    assert.equal(failed.budget?.usedCalls, 1);
    assert.equal(failed.budget?.usedCostUnits, 2);
    assert.equal(failed.budget?.usedOutputBytes, 0);
    const timedOut = await sandbox.execute("slow", {}, { sessionId: "s", timeoutMs: 20 });
    assert.equal(timedOut.decision, "timeout");
    assert.equal(timedOut.budget?.usedCalls, 2);
    assert.equal(timedOut.budget?.usedCostUnits, 5);
    assert.equal(timedOut.budget?.usedOutputBytes, 0);
    assert.equal(timedOut.budget?.remainingOutputBytes, 100);
  });

  test("budget audit entries recompute to the live snapshot", async () => {
    const { sandbox } = rig({}, 2);
    sandbox.openSession("s", { maxCalls: 10, maxCostUnits: 50, maxOutputBytes: 1_000 });
    await sandbox.execute("echo", { text: "hello" }, { sessionId: "s" });
    await sandbox.execute("echo", {}, { sessionId: "s" }); // denied, charges nothing
    await sandbox.execute("echo", { text: "world!" }, { sessionId: "s" });

    const entries = sandbox.auditLog().filter((entry) => entry.sessionId === "s");
    assert.equal(entries.length, 3);
    const sum = (pick: (b: NonNullable<(typeof entries)[number]["budget"]>) => number) =>
      entries.reduce((total, entry) => total + pick(entry.budget as never), 0);
    const snapshot = sandbox.budgetSnapshot("s");
    assert.equal(sum((b) => b.chargedCalls), snapshot?.usedCalls);
    assert.equal(sum((b) => b.chargedOutputBytes), snapshot?.usedOutputBytes);
    assert.equal(sum((b) => b.chargedCostUnits), snapshot?.usedCostUnits);
    assert.equal(snapshot?.usedCalls, 2);
    assert.equal(snapshot?.usedOutputBytes, 11);
    assert.equal(snapshot?.usedCostUnits, 4);
    assert.equal(snapshot?.remainingCalls, 8);
    assert.equal(snapshot?.remainingOutputBytes, 989);
    assert.equal(snapshot?.remainingCostUnits, 46);
    const last = entries[entries.length - 1]?.budget;
    assert.equal(last?.usedCalls, snapshot?.usedCalls);
    assert.equal(last?.remainingCostUnits, snapshot?.remainingCostUnits);
  });

  test("concurrent calls cannot both spend the same quota", async () => {
    const sandbox = new ToolCallSandbox({ maxConcurrent: 4 });
    let handlerCalls = 0;
    let release: (() => void) | undefined;
    sandbox.register({
      name: "blocker",
      description: "Blocks until released.",
      inputSchema: { type: "object", additionalProperties: false, properties: {} },
      handler: () => {
        handlerCalls += 1;
        return new Promise<string>((resolveBlock) => {
          release = () => resolveBlock("done");
        });
      },
    });
    sandbox.openSession("s", { maxCalls: 1 });
    const first = sandbox.execute("blocker", {}, { sessionId: "s" });
    const second = await sandbox.execute("blocker", {}, { sessionId: "s" });
    assert.equal(second.errorCode, "BUDGET_EXHAUSTED");
    assert.equal(second.budgetDimension, "calls");
    assert.equal(handlerCalls, 1, "reservation is atomic: second handler never ran");
    release?.();
    const firstResult = await first;
    assert.equal(firstResult.decision, "allow");
    assert.equal(firstResult.budget?.usedCalls, 1);
  });

  test("concurrent byte reservations keep the cumulative cap hard", async () => {
    const sandbox = new ToolCallSandbox({ maxConcurrent: 4, defaultMaxOutputBytes: 100 });
    const releases: Array<() => void> = [];
    sandbox.register({
      name: "burst",
      description: "Returns 8 bytes once released.",
      inputSchema: { type: "object", additionalProperties: false, properties: {} },
      handler: () =>
        new Promise<string>((resolveBurst) => {
          releases.push(() => resolveBurst("12345678"));
        }),
    });
    sandbox.openSession("s", { maxOutputBytes: 10 });
    const first = sandbox.execute("burst", {}, { sessionId: "s" });
    // The in-flight call reserves the full remaining allowance (its
    // output size is unknown until it settles), so a concurrent call
    // sees an exhausted byte budget and is denied before executing.
    const second = await sandbox.execute("burst", {}, { sessionId: "s" });
    assert.equal(second.errorCode, "BUDGET_EXHAUSTED");
    assert.equal(second.budgetDimension, "outputBytes");
    assert.equal(releases.length, 1, "second handler never ran");
    releases[0]?.();
    const firstResult = await first;
    assert.equal(firstResult.decision, "allow");
    assert.equal(firstResult.output, "12345678");
    // Settlement releases the unused reservation: 8 of 10 bytes spent.
    assert.equal(sandbox.budgetSnapshot("s")?.usedOutputBytes, 8);
    assert.equal(sandbox.budgetSnapshot("s")?.remainingOutputBytes, 2);
    const thirdPromise = sandbox.execute("burst", {}, { sessionId: "s" });
    await new Promise((resolveTick) => setTimeout(resolveTick, 10));
    assert.equal(releases.length, 2);
    releases[1]?.();
    const third = await thirdPromise;
    assert.equal(third.output, "12", "third call truncated to the 2 remaining bytes");
    assert.equal(sandbox.budgetSnapshot("s")?.usedOutputBytes, 10);
    assert.equal(sandbox.budgetSnapshot("s")?.remainingOutputBytes, 0);
  });

  test("the handler context carries the session id", async () => {
    const sandbox = new ToolCallSandbox();
    let seen: string | undefined;
    sandbox.register({
      name: "probe",
      description: "Reports its session.",
      inputSchema: { type: "object", additionalProperties: false, properties: {} },
      handler: (_args, ctx) => {
        seen = ctx.sessionId;
        return "ok";
      },
    });
    sandbox.openSession("ctx-session", { maxCalls: 5 });
    await sandbox.execute("probe", {}, { sessionId: "ctx-session" });
    assert.equal(seen, "ctx-session");
    await sandbox.execute("probe", {});
    assert.equal(seen, undefined);
  });

  test("audit budget snapshots are defensive copies", async () => {
    const { sandbox } = rig();
    sandbox.openSession("s", { maxCalls: 5 });
    await sandbox.execute("echo", { text: "a" }, { sessionId: "s" });
    const log = sandbox.auditLog();
    const budget = log[0]?.budget as { usedCalls: number };
    budget.usedCalls = 999;
    assert.equal(sandbox.auditLog()[0]?.budget?.usedCalls, 1);
    assert.equal(sandbox.budgetSnapshot("s")?.usedCalls, 1);
  });

  test("invalid budgets, sessions, and cost declarations fail closed", () => {
    const { sandbox } = rig();
    const invalidBudgets: unknown[] = [
      {},
      { maxCalls: -1 },
      { maxCalls: 1.5 },
      { maxOutputBytes: Number.NaN },
      { maxCostUnits: -0.5 },
      { maxCostUnits: Number.POSITIVE_INFINITY },
      { maxCalls: 1, surprise: 2 },
      null,
      "lots",
    ];
    for (const bad of invalidBudgets) {
      assert.throws(
        () => sandbox.openSession("bad", bad as never),
        (err: unknown) => err instanceof ToolError && err.code === "INVALID_BUDGET",
      );
    }
    assert.throws(
      () => sandbox.openSession("", { maxCalls: 1 }),
      (err: unknown) => err instanceof ToolError && err.code === "INVALID_SESSION",
    );
    assert.throws(
      () => sandbox.openSession("nobudget"),
      (err: unknown) => err instanceof ToolError && err.code === "INVALID_BUDGET",
    );
    sandbox.openSession("dup", { maxCalls: 1 });
    assert.throws(
      () => sandbox.openSession("dup", { maxCalls: 1 }),
      (err: unknown) => err instanceof ToolError && err.code === "SESSION_EXISTS",
    );
    assert.throws(
      () => sandbox.resetSession("missing"),
      (err: unknown) => err instanceof ToolError && err.code === "SESSION_NOT_FOUND",
    );
    assert.throws(
      () =>
        sandbox.register({
          name: "negative",
          description: "Bad cost.",
          inputSchema: { type: "object" },
          costUnits: -1,
          handler: () => "",
        }),
      (err: unknown) => err instanceof ToolError && err.code === "INVALID_TOOL",
    );
    assert.throws(
      () => new ToolCallSandbox({ sessionBudget: { maxCalls: -1 } }),
      (err: unknown) => err instanceof ToolError && err.code === "INVALID_BUDGET",
    );
  });

  test("a configured default session budget applies when openSession omits one", async () => {
    const { sandbox } = rig({ sessionBudget: { maxCalls: 1 } });
    const opened = sandbox.openSession("s");
    assert.equal(opened.remainingCalls, 1);
    const first = await sandbox.execute("echo", { text: "a" }, { sessionId: "s" });
    assert.equal(first.decision, "allow");
    const second = await sandbox.execute("echo", { text: "b" }, { sessionId: "s" });
    assert.equal(second.errorCode, "BUDGET_EXHAUSTED");
  });
});
