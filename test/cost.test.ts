import assert from "node:assert/strict";
import { describe, test } from "node:test";
import {
  CostAccountant,
  ToolCallSandbox,
  ToolError,
  normalizeToolPrice,
  type SandboxOptions,
  type Schema,
  type ToolDefinition,
} from "../src/index.js";

const schema: Schema = {
  type: "object",
  required: ["id"],
  additionalProperties: false,
  properties: { id: { type: "string" } },
};

function tool(
  counter: { runs: number },
  overrides: Partial<ToolDefinition> = {},
): ToolDefinition {
  return {
    name: "lookup",
    description: "Look up a record by id.",
    capabilities: ["read"],
    inputSchema: schema,
    handler: (args) => {
      counter.runs += 1;
      return `record ${String(args["id"])}`;
    },
    ...overrides,
  };
}

// 2023-11-14T22:13:20Z; day rollover tests advance past UTC midnight.
const T0 = 1_700_000_000_000;

function clocked(options: SandboxOptions = {}): {
  sandbox: ToolCallSandbox;
  advance: (ms: number) => void;
  set: (ms: number) => void;
} {
  let nowMs = T0;
  const sandbox = new ToolCallSandbox({ now: () => nowMs, ...options });
  return {
    sandbox,
    advance: (ms: number) => {
      nowMs += ms;
    },
    set: (ms: number) => {
      nowMs = ms;
    },
  };
}

describe("price declaration", () => {
  test("normalizes both bases and rejects malformed prices fail-closed", () => {
    assert.deepEqual(normalizeToolPrice({ perCallMicroUnits: 250 }, "t"), {
      basis: "per-call",
      microUnits: 250,
    });
    assert.deepEqual(normalizeToolPrice({ perByteMicroUnits: 3 }, "t"), {
      basis: "per-byte",
      microUnits: 3,
    });
    assert.equal(normalizeToolPrice(undefined, "t"), undefined);
    const bad: unknown[] = [
      {},
      { perCallMicroUnits: 1, perByteMicroUnits: 1 },
      { perCallMicroUnits: -1 },
      { perCallMicroUnits: 1.5 },
      { perByteMicroUnits: Number.NaN },
      { perCallMicroUnits: 10, currency: "USD" },
      "free",
      [100],
    ];
    for (const price of bad) {
      assert.throws(
        () => normalizeToolPrice(price as never, "t"),
        (err: unknown) => err instanceof ToolError && err.code === "INVALID_TOOL",
      );
    }
  });

  test("malformed price throws at registration; malformed cost budget at construction", () => {
    const counter = { runs: 0 };
    const { sandbox } = clocked();
    assert.throws(
      () => sandbox.register(tool(counter, { price: { perCallMicroUnits: -5 } })),
      (err: unknown) => err instanceof ToolError && err.code === "INVALID_TOOL",
    );
    for (const costBudget of [
      {},
      { perPrincipal: {} },
      { perPrincipal: { maxMicroUnitsPerDay: -1 } },
      { perPrincipal: { maxMicroUnitsPerSession: 2.5 } },
      { perPrincipal: { maxMicroUnitsPerDay: 100 }, extra: true },
    ]) {
      assert.throws(
        () => new ToolCallSandbox({ costBudget: costBudget as never }),
        (err: unknown) => err instanceof ToolError && err.code === "INVALID_OPTION",
      );
    }
  });

  test("listTools reports the normalized price or null", () => {
    const counter = { runs: 0 };
    const { sandbox } = clocked();
    sandbox.register(tool(counter, { price: { perByteMicroUnits: 7 } }));
    sandbox.register(tool(counter, { name: "free_tool" }));
    const listed = sandbox.listTools();
    assert.deepEqual(listed.find((t) => t.name === "lookup")?.price, {
      basis: "per-byte",
      microUnits: 7,
    });
    assert.equal(listed.find((t) => t.name === "free_tool")?.price, null);
  });
});

describe("cost ledger", () => {
  test("per-call charges append ledger entries tied to audit sequences", async () => {
    const counter = { runs: 0 };
    const { sandbox } = clocked();
    sandbox.register(tool(counter, { price: { perCallMicroUnits: 250 } }));
    const first = await sandbox.execute("lookup", { id: "a" }, { principal: "agent-1" });
    const second = await sandbox.execute("lookup", { id: "b" }, { principal: "agent-2" });
    assert.equal(first.ok, true);
    assert.deepEqual(first.cost, {
      principal: "agent-1",
      charged: true,
      amountMicroUnits: 250,
      priceBasis: "per-call",
      unitMicroUnits: 250,
    });
    const ledger = sandbox.costLedger();
    assert.equal(ledger.length, 2);
    assert.equal(ledger[0]?.auditSeq, first.auditSeq);
    assert.equal(ledger[1]?.auditSeq, second.auditSeq);
    assert.equal(ledger[0]?.principal, "agent-1");
    assert.equal(ledger[0]?.decision, "allow");
    const audit = sandbox.auditLog();
    assert.equal(audit[0]?.cost?.amountMicroUnits, 250);
    // Unpriced tools carry no cost record and no ledger entry.
    sandbox.register(tool(counter, { name: "free_tool" }));
    const free = await sandbox.execute("free_tool", { id: "c" });
    assert.equal(free.cost, undefined);
    assert.equal(sandbox.costLedger().length, 2);
  });

  test("gate denials charge nothing and append nothing", async () => {
    const counter = { runs: 0 };
    const { sandbox } = clocked({
      capabilityPolicy: { capabilities: { destructive: "deny" } },
      rateLimit: { perTool: { capacity: 1, refillPerSecond: 0.001 } },
    });
    sandbox.register(tool(counter, { price: { perCallMicroUnits: 100 } }));
    sandbox.register(
      tool(counter, {
        name: "wipe",
        capabilities: ["destructive"],
        price: { perCallMicroUnits: 100 },
      }),
    );
    // Validation denial.
    const invalid = await sandbox.execute("lookup", { id: 42 });
    assert.equal(invalid.errorCode, "INVALID_ARGUMENTS");
    // Capability denial.
    const denied = await sandbox.execute("wipe", { id: "x" });
    assert.equal(denied.errorCode, "CAPABILITY_DENIED");
    // One admitted call drains the bucket; the next is rate-limited.
    const ok = await sandbox.execute("lookup", { id: "a" });
    assert.equal(ok.ok, true);
    const limited = await sandbox.execute("lookup", { id: "b" });
    assert.equal(limited.errorCode, "RATE_LIMITED");
    assert.equal(counter.runs, 1);
    const ledger = sandbox.costLedger();
    assert.equal(ledger.length, 1);
    assert.equal(ledger[0]?.auditSeq, ok.auditSeq);
    assert.equal(sandbox.spendReport().totalMicroUnits, 100);
  });

  test("per-byte price charges delivered bytes, capped by truncation", async () => {
    const counter = { runs: 0 };
    const { sandbox } = clocked();
    sandbox.register(
      tool(counter, {
        price: { perByteMicroUnits: 10 },
        handler: () => "x".repeat(100),
      }),
    );
    const full = await sandbox.execute("lookup", { id: "a" }, { principal: "p" });
    assert.equal(full.cost?.deliveredBytes, 100);
    assert.equal(full.cost?.amountMicroUnits, 1_000);
    const capped = await sandbox.execute(
      "lookup",
      { id: "b" },
      { principal: "p", maxOutputBytes: 30 },
    );
    assert.equal(capped.truncated, true);
    assert.equal(capped.cost?.deliveredBytes, 30);
    assert.equal(capped.cost?.amountMicroUnits, 300);
    assert.equal(sandbox.spendReport().totalMicroUnits, 1_300);
  });

  test("handler error and timeout still charge per-call; per-byte error charges zero", async () => {
    const counter = { runs: 0 };
    const { sandbox } = clocked();
    sandbox.register(
      tool(counter, {
        price: { perCallMicroUnits: 400 },
        handler: () => {
          throw new Error("upstream down");
        },
      }),
    );
    const failed = await sandbox.execute("lookup", { id: "a" }, { principal: "p" });
    assert.equal(failed.decision, "error");
    assert.equal(failed.cost?.charged, true);
    assert.equal(failed.cost?.amountMicroUnits, 400);
    sandbox.register(
      tool(counter, {
        name: "bytes",
        price: { perByteMicroUnits: 10 },
        handler: () => {
          throw new Error("nope");
        },
      }),
    );
    const byteFailed = await sandbox.execute("bytes", { id: "a" }, { principal: "p" });
    assert.equal(byteFailed.cost?.amountMicroUnits, 0);
    const ledger = sandbox.costLedger();
    assert.equal(ledger.length, 2);
    assert.equal(ledger[0]?.decision, "error");
    assert.equal(sandbox.spendReport().totalMicroUnits, 400);
  });

  test("streaming charges per delivered byte", async () => {
    const counter = { runs: 0 };
    const { sandbox } = clocked();
    sandbox.register(
      tool(counter, {
        price: { perByteMicroUnits: 5 },
        handler: async function* () {
          yield "hello ";
          yield "world";
        },
      }),
    );
    const result = await sandbox.execute("lookup", { id: "a" }, { principal: "p" });
    assert.equal(result.ok, true);
    assert.equal(result.cost?.deliveredBytes, 11);
    assert.equal(result.cost?.amountMicroUnits, 55);
  });

  test("each retry attempt is charged separately", async () => {
    const counter = { runs: 0 };
    const { sandbox } = clocked({ sleep: async () => undefined, random: () => 0 });
    let attempts = 0;
    sandbox.register(
      tool(counter, {
        price: { perCallMicroUnits: 150 },
        idempotent: true,
        resilience: { retry: { maxAttempts: 3, initialDelayMs: 1 } },
        handler: () => {
          attempts += 1;
          if (attempts < 3) throw new Error("flaky");
          return "ok";
        },
      }),
    );
    const result = await sandbox.execute("lookup", { id: "a" }, { principal: "p" });
    assert.equal(result.ok, true);
    assert.equal(result.resilience?.attempts, 3);
    const ledger = sandbox.costLedger();
    assert.equal(ledger.length, 3);
    assert.deepEqual(
      ledger.map((entry) => entry.decision),
      ["error", "error", "allow"],
    );
    assert.equal(new Set(ledger.map((entry) => entry.auditSeq)).size, 3);
    assert.equal(sandbox.spendReport().totalMicroUnits, 450);
  });

  test("anonymous priced calls land in the null-principal bucket", async () => {
    const counter = { runs: 0 };
    const { sandbox } = clocked();
    sandbox.register(tool(counter, { price: { perCallMicroUnits: 90 } }));
    const result = await sandbox.execute("lookup", { id: "a" });
    assert.equal(result.ok, true);
    assert.equal(result.cost?.principal, undefined);
    const report = sandbox.spendReport();
    assert.deepEqual(report.byPrincipal, [
      { principal: null, calls: 1, amountMicroUnits: 90 },
    ]);
  });

  test("spend report reconciles by tool, by principal, and against the ledger", async () => {
    const counter = { runs: 0 };
    const { sandbox, advance } = clocked();
    sandbox.register(tool(counter, { price: { perCallMicroUnits: 100 } }));
    sandbox.register(
      tool(counter, { name: "search", price: { perCallMicroUnits: 30 } }),
    );
    await sandbox.execute("lookup", { id: "1" }, { principal: "agent-1" });
    await sandbox.execute("lookup", { id: "2" }, { principal: "agent-1" });
    await sandbox.execute("search", { id: "3" }, { principal: "agent-2" });
    advance(60_000);
    await sandbox.execute("search", { id: "4" }, { principal: "agent-1" });

    const report = sandbox.spendReport();
    assert.equal(report.entries, 4);
    assert.equal(report.totalMicroUnits, 260);
    assert.deepEqual(report.byTool, [
      { tool: "lookup", calls: 2, amountMicroUnits: 200 },
      { tool: "search", calls: 2, amountMicroUnits: 60 },
    ]);
    assert.deepEqual(report.byPrincipal, [
      { principal: "agent-1", calls: 3, amountMicroUnits: 230 },
      { principal: "agent-2", calls: 1, amountMicroUnits: 30 },
    ]);
    const ledgerSum = sandbox
      .costLedger()
      .reduce((sum, entry) => sum + entry.amountMicroUnits, 0);
    assert.equal(report.totalMicroUnits, ledgerSum);

    // Window filter: only the post-advance entry.
    const windowed = sandbox.spendReport({ fromMs: T0 + 60_000 });
    assert.equal(windowed.entries, 1);
    assert.equal(windowed.totalMicroUnits, 30);
    const before = sandbox.spendReport({ toMs: T0 + 60_000 });
    assert.equal(before.entries, 3);
    assert.equal(before.totalMicroUnits, 230);
    assert.throws(
      () => sandbox.spendReport({ fromMs: 10, toMs: 5 }),
      (err: unknown) => err instanceof ToolError && err.code === "INVALID_OPTION",
    );
  });

  test("resetCostLedger forgets entries and windows", async () => {
    const counter = { runs: 0 };
    const { sandbox } = clocked({
      costBudget: { perPrincipal: { maxMicroUnitsPerDay: 100 } },
    });
    sandbox.register(tool(counter, { price: { perCallMicroUnits: 100 } }));
    await sandbox.execute("lookup", { id: "a" }, { principal: "p" });
    const blocked = await sandbox.execute("lookup", { id: "b" }, { principal: "p" });
    assert.equal(blocked.errorCode, "COST_BUDGET_EXHAUSTED");
    sandbox.resetCostLedger();
    assert.equal(sandbox.costLedger().length, 0);
    const after = await sandbox.execute("lookup", { id: "c" }, { principal: "p" });
    assert.equal(after.ok, true);
  });
});

describe("cost budget", () => {
  test("daily ceiling: exact limit admitted, next call denied by name", async () => {
    const counter = { runs: 0 };
    const { sandbox } = clocked({
      costBudget: { perPrincipal: { maxMicroUnitsPerDay: 500 } },
    });
    sandbox.register(tool(counter, { price: { perCallMicroUnits: 250 } }));
    const first = await sandbox.execute("lookup", { id: "a" }, { principal: "p" });
    assert.equal(first.cost?.daySpentMicroUnits, 250);
    assert.equal(first.cost?.dayLimitMicroUnits, 500);
    const second = await sandbox.execute("lookup", { id: "b" }, { principal: "p" });
    assert.equal(second.ok, true);
    assert.equal(second.cost?.daySpentMicroUnits, 500);
    const third = await sandbox.execute("lookup", { id: "c" }, { principal: "p" });
    assert.equal(third.ok, false);
    assert.equal(third.decision, "deny");
    assert.equal(third.errorCode, "COST_BUDGET_EXHAUSTED");
    assert.equal(third.cost?.charged, false);
    assert.equal(third.cost?.amountMicroUnits, 0);
    assert.equal(third.cost?.exhaustedWindow, "day");
    assert.equal(third.cost?.daySpentMicroUnits, 500);
    assert.equal(counter.runs, 2);
    assert.equal(sandbox.costLedger().length, 2);
    // A different principal has its own window.
    const other = await sandbox.execute("lookup", { id: "d" }, { principal: "q" });
    assert.equal(other.ok, true);
  });

  test("daily window rolls over at UTC midnight", async () => {
    const counter = { runs: 0 };
    const { sandbox, set } = clocked({
      costBudget: { perPrincipal: { maxMicroUnitsPerDay: 100 } },
    });
    sandbox.register(tool(counter, { price: { perCallMicroUnits: 100 } }));
    await sandbox.execute("lookup", { id: "a" }, { principal: "p" });
    const blocked = await sandbox.execute("lookup", { id: "b" }, { principal: "p" });
    assert.equal(blocked.errorCode, "COST_BUDGET_EXHAUSTED");
    set(Date.parse("2023-11-15T00:00:01Z"));
    const nextDay = await sandbox.execute("lookup", { id: "c" }, { principal: "p" });
    assert.equal(nextDay.ok, true);
    assert.equal(nextDay.cost?.daySpentMicroUnits, 100);
  });

  test("session ceiling applies per principal per session", async () => {
    const counter = { runs: 0 };
    const { sandbox } = clocked({
      costBudget: { perPrincipal: { maxMicroUnitsPerSession: 300 } },
    });
    sandbox.register(tool(counter, { price: { perCallMicroUnits: 200 } }));
    sandbox.openSession("s1", { maxCalls: 10 });
    sandbox.openSession("s2", { maxCalls: 10 });
    const first = await sandbox.execute(
      "lookup",
      { id: "a" },
      { principal: "p", sessionId: "s1" },
    );
    assert.equal(first.cost?.sessionSpentMicroUnits, 200);
    assert.equal(first.cost?.sessionLimitMicroUnits, 300);
    const blocked = await sandbox.execute(
      "lookup",
      { id: "b" },
      { principal: "p", sessionId: "s1" },
    );
    assert.equal(blocked.errorCode, "COST_BUDGET_EXHAUSTED");
    assert.equal(blocked.cost?.exhaustedWindow, "session");
    // Same principal, other session: fresh window.
    const otherSession = await sandbox.execute(
      "lookup",
      { id: "c" },
      { principal: "p", sessionId: "s2" },
    );
    assert.equal(otherSession.ok, true);
    // No session: the session window does not apply.
    const noSession = await sandbox.execute("lookup", { id: "d" }, { principal: "p" });
    assert.equal(noSession.ok, true);
    assert.equal(noSession.cost?.sessionSpentMicroUnits, undefined);
  });

  test("day window is judged before the session window", async () => {
    const counter = { runs: 0 };
    const { sandbox } = clocked({
      costBudget: {
        perPrincipal: { maxMicroUnitsPerDay: 100, maxMicroUnitsPerSession: 100 },
      },
    });
    sandbox.register(tool(counter, { price: { perCallMicroUnits: 150 } }));
    sandbox.openSession("s1", { maxCalls: 10 });
    const result = await sandbox.execute(
      "lookup",
      { id: "a" },
      { principal: "p", sessionId: "s1" },
    );
    assert.equal(result.errorCode, "COST_BUDGET_EXHAUSTED");
    assert.equal(result.cost?.exhaustedWindow, "day");
  });

  test("priced call without principal fails closed; unpriced and free tools run", async () => {
    const counter = { runs: 0 };
    const { sandbox } = clocked({
      costBudget: { perPrincipal: { maxMicroUnitsPerDay: 1_000 } },
    });
    sandbox.register(tool(counter, { price: { perCallMicroUnits: 100 } }));
    sandbox.register(tool(counter, { name: "free_tool" }));
    sandbox.register(
      tool(counter, { name: "zero", price: { perCallMicroUnits: 0 } }),
    );
    const anonymous = await sandbox.execute("lookup", { id: "a" });
    assert.equal(anonymous.errorCode, "PRINCIPAL_REQUIRED");
    assert.equal(anonymous.cost?.charged, false);
    assert.equal(counter.runs, 0);
    const free = await sandbox.execute("free_tool", { id: "b" });
    assert.equal(free.ok, true);
    const zero = await sandbox.execute("zero", { id: "c" });
    assert.equal(zero.ok, true);
    assert.equal(zero.cost?.amountMicroUnits, 0);
    // Session id is the fallback identity, as with rate limits.
    sandbox.openSession("sess", { maxCalls: 5 });
    const inSession = await sandbox.execute("lookup", { id: "d" }, { sessionId: "sess" });
    assert.equal(inSession.ok, true);
    assert.equal(inSession.cost?.principal, "sess");
  });

  test("per-byte worst case reserves the output cap against the budget", async () => {
    const counter = { runs: 0 };
    const { sandbox } = clocked({
      costBudget: { perPrincipal: { maxMicroUnitsPerDay: 500 } },
    });
    sandbox.register(
      tool(counter, {
        price: { perByteMicroUnits: 10 },
        maxOutputBytes: 40,
        handler: () => {
          counter.runs += 1;
          return "short";
        },
      }),
    );
    // Worst case 40 * 10 = 400 fits; settles to 5 * 10 = 50.
    const first = await sandbox.execute("lookup", { id: "a" }, { principal: "p" });
    assert.equal(first.ok, true);
    assert.equal(first.cost?.amountMicroUnits, 50);
    assert.equal(first.cost?.daySpentMicroUnits, 50);
    // 50 + 400 worst case still fits under 500.
    const second = await sandbox.execute("lookup", { id: "b" }, { principal: "p" });
    assert.equal(second.ok, true);
    // A larger per-call cap pushes the worst case over: 100 + 600 > 500.
    const blocked = await sandbox.execute(
      "lookup",
      { id: "c" },
      { principal: "p", maxOutputBytes: 60 },
    );
    assert.equal(blocked.errorCode, "COST_BUDGET_EXHAUSTED");
    assert.equal(counter.runs, 2);
  });

  test("concurrent calls cannot both spend the last micro-units", async () => {
    const counter = { runs: 0 };
    const { sandbox } = clocked({
      costBudget: { perPrincipal: { maxMicroUnitsPerDay: 500 } },
    });
    let release: () => void = () => undefined;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    sandbox.register(
      tool(counter, {
        price: { perCallMicroUnits: 400 },
        handler: async () => {
          counter.runs += 1;
          await gate;
          return "done";
        },
      }),
    );
    const firstPromise = sandbox.execute("lookup", { id: "a" }, { principal: "p" });
    // Let the first call reach its handler (reservation held).
    await new Promise((resolve) => setImmediate(resolve));
    const second = await sandbox.execute("lookup", { id: "b" }, { principal: "p" });
    assert.equal(second.errorCode, "COST_BUDGET_EXHAUSTED");
    release();
    const first = await firstPromise;
    assert.equal(first.ok, true);
    assert.equal(sandbox.costLedger().length, 1);
    assert.equal(sandbox.spendReport().totalMicroUnits, 400);
  });

  test("cost denial spends no rate token and no session budget", async () => {
    const counter = { runs: 0 };
    const { sandbox } = clocked({
      costBudget: { perPrincipal: { maxMicroUnitsPerDay: 100 } },
      rateLimit: { perPrincipal: { capacity: 1, refillPerSecond: 0.001 } },
    });
    sandbox.register(tool(counter, { price: { perCallMicroUnits: 200 } }));
    sandbox.openSession("s1", { maxCalls: 5 });
    const denied = await sandbox.execute(
      "lookup",
      { id: "a" },
      { principal: "p", sessionId: "s1" },
    );
    assert.equal(denied.errorCode, "COST_BUDGET_EXHAUSTED");
    assert.equal(denied.rateLimit?.charged, false);
    assert.equal(denied.budget?.usedCalls, 0);
    // The token is still there for an unpriced call.
    sandbox.register(tool(counter, { name: "free_tool" }));
    const free = await sandbox.execute("free_tool", { id: "b" }, { principal: "p" });
    assert.equal(free.ok, true);
    assert.equal(free.rateLimit?.charged, true);
  });

  test("session volume budget is judged before the cost budget", async () => {
    const counter = { runs: 0 };
    const { sandbox } = clocked({
      costBudget: { perPrincipal: { maxMicroUnitsPerDay: 1 } },
    });
    sandbox.register(tool(counter, { price: { perCallMicroUnits: 200 } }));
    sandbox.openSession("s1", { maxCalls: 0 + 1, maxCostUnits: 0 });
    const result = await sandbox.execute(
      "lookup",
      { id: "a" },
      { principal: "p", sessionId: "s1" },
    );
    assert.equal(result.errorCode, "BUDGET_EXHAUSTED");
    assert.equal(result.cost, undefined);
  });

  test("refreshTool reprices future calls, never past entries", async () => {
    const counter = { runs: 0 };
    const { sandbox } = clocked();
    const definition = tool(counter, { price: { perCallMicroUnits: 100 } });
    sandbox.register(definition);
    await sandbox.execute("lookup", { id: "a" }, { principal: "p" });
    sandbox.refreshTool({ ...definition, price: { perCallMicroUnits: 300 } });
    await sandbox.execute("lookup", { id: "b" }, { principal: "p" });
    assert.deepEqual(
      sandbox.costLedger().map((entry) => entry.amountMicroUnits),
      [100, 300],
    );
  });
});

describe("cost planning preview", () => {
  test("plan previews cost denials cumulatively and touches no ledger", async () => {
    const counter = { runs: 0 };
    const { sandbox } = clocked({
      costBudget: { perPrincipal: { maxMicroUnitsPerDay: 500 } },
    });
    sandbox.register(tool(counter, { price: { perCallMicroUnits: 250 } }));
    const plan = sandbox.plan(
      [
        { tool: "lookup", args: { id: "a" } },
        { tool: "lookup", args: { id: "b" } },
        { tool: "lookup", args: { id: "c" } },
      ],
      { principal: "p" },
    );
    assert.deepEqual(
      plan.entries.map((entry) => entry.verdict),
      ["allow", "allow", "deny"],
    );
    assert.equal(plan.entries[0]?.cost?.charged, true);
    assert.equal(plan.entries[0]?.cost?.amountMicroUnits, 250);
    assert.equal(plan.entries[1]?.cost?.daySpentMicroUnits, 500);
    assert.equal(plan.entries[2]?.errorCode, "COST_BUDGET_EXHAUSTED");
    assert.equal(plan.entries[2]?.cost?.exhaustedWindow, "day");
    assert.equal(counter.runs, 0);
    assert.equal(sandbox.costLedger().length, 0);
    // Real execution still sees the full window.
    const real = await sandbox.execute("lookup", { id: "a" }, { principal: "p" });
    assert.equal(real.ok, true);
  });

  test("plan without a cost budget still estimates the worst-case charge", () => {
    const counter = { runs: 0 };
    const { sandbox } = clocked();
    sandbox.register(
      tool(counter, { price: { perByteMicroUnits: 10 }, maxOutputBytes: 25 }),
    );
    const plan = sandbox.plan([{ tool: "lookup", args: { id: "a" } }]);
    assert.equal(plan.entries[0]?.verdict, "allow");
    assert.equal(plan.entries[0]?.cost?.amountMicroUnits, 250);
    assert.equal(sandbox.planAuditLog()[0]?.cost?.amountMicroUnits, 250);
  });
});

describe("CostAccountant standalone", () => {
  test("reservations count toward spend until released", () => {
    const accountant = new CostAccountant();
    const reservation = accountant.reserve(400, {
      dayKey: CostAccountant.dayWindowKey("p", T0),
    });
    assert.equal(accountant.daySpend("p", T0), 400);
    assert.equal(accountant.settledDaySpend("p", T0), 0);
    accountant.release(reservation);
    accountant.release(reservation); // idempotent
    assert.equal(accountant.daySpend("p", T0), 0);
  });
});
