import assert from "node:assert/strict";
import { describe, test } from "node:test";
import {
  ToolCallSandbox,
  ToolError,
  type SagaStep,
  type Schema,
  type ToolDefinition,
} from "../src/index.js";

const schema: Schema = {
  type: "object",
  required: ["id"],
  additionalProperties: false,
  properties: { id: { type: "string" } },
};

/**
 * A tiny booking world: reserve / charge / ship mutate a ledger,
 * release / refund undo them. The ledger is the ground truth the
 * saga is judged against, not the saga's own report.
 */
function bookingWorld() {
  const ledger: string[] = [];
  const mk = (
    name: string,
    apply: (id: string) => string,
    extra: Partial<ToolDefinition> = {},
  ): ToolDefinition => ({
    name,
    description: `${name} test tool`,
    inputSchema: schema,
    capabilities: ["write"],
    handler: (args) => apply(args["id"] as string),
    ...extra,
  });
  const sandbox = new ToolCallSandbox();
  sandbox.register(mk("reserve", (id) => (ledger.push(`reserved:${id}`), `reservation ${id}`)));
  sandbox.register(mk("release", (id) => (ledger.push(`released:${id}`), `released ${id}`)));
  sandbox.register(mk("charge", (id) => (ledger.push(`charged:${id}`), `charge ${id}`)));
  sandbox.register(mk("refund", (id) => (ledger.push(`refunded:${id}`), `refund ${id}`)));
  sandbox.register(
    mk("ship", (id) => {
      throw new ToolError("CARRIER_DOWN", `carrier cannot ship ${id}`);
    }),
  );
  const steps: SagaStep[] = [
    {
      name: "reserve-room",
      tool: "reserve",
      args: { id: "room-1" },
      compensate: { tool: "release", args: { id: "room-1" } },
    },
    {
      name: "charge-card",
      tool: "charge",
      args: { id: "pay-1" },
      compensate: { tool: "refund", args: { id: "pay-1" } },
    },
    { name: "ship-box", tool: "ship", args: { id: "box-1" } },
  ];
  return { sandbox, ledger, steps };
}

describe("saga compensation rollback", () => {
  test("a fully successful saga completes with no compensations", async () => {
    const { sandbox, ledger, steps } = bookingWorld();
    const result = await sandbox.executeSaga(steps.slice(0, 2));
    assert.equal(result.status, "completed");
    assert.equal(result.failedStepIndex, undefined);
    assert.deepEqual(result.compensations, []);
    assert.deepEqual(
      result.steps.map((s) => s.result.output),
      ["reservation room-1", "charge pay-1"],
    );
    assert.deepEqual(ledger, ["reserved:room-1", "charged:pay-1"]);
  });

  test("a failed step compensates completed steps in reverse order", async () => {
    const { sandbox, ledger, steps } = bookingWorld();
    const result = await sandbox.executeSaga(steps);
    assert.equal(result.status, "rolled-back");
    assert.equal(result.failedStepIndex, 2);
    assert.equal(result.steps[2]?.result.errorCode, "CARRIER_DOWN");
    assert.deepEqual(
      result.compensations.map((c) => [c.stepIndex, c.outcome]),
      [
        [1, "compensated"],
        [0, "compensated"],
      ],
    );
    // Ground truth: refund happened before release, failing step not undone.
    assert.deepEqual(ledger, [
      "reserved:room-1",
      "charged:pay-1",
      "refunded:pay-1",
      "released:room-1",
    ]);
  });

  test("steps after the failure never run", async () => {
    const { sandbox, ledger, steps } = bookingWorld();
    const result = await sandbox.executeSaga([
      steps[0] as SagaStep,
      steps[2] as SagaStep,
      steps[1] as SagaStep,
    ]);
    assert.equal(result.status, "rolled-back");
    assert.equal(result.steps.length, 2);
    assert.deepEqual(ledger, ["reserved:room-1", "released:room-1"]);
  });

  test("a gate denial triggers rollback just like a handler error", async () => {
    const { sandbox, ledger, steps } = bookingWorld();
    const result = await sandbox.executeSaga([
      steps[0] as SagaStep,
      { tool: "shell", args: { id: "x" } },
    ]);
    assert.equal(result.status, "rolled-back");
    assert.equal(result.steps[1]?.result.errorCode, "TOOL_NOT_ALLOWED");
    assert.deepEqual(ledger, ["reserved:room-1", "released:room-1"]);
  });

  test("a timeout triggers rollback", async () => {
    const { sandbox, ledger, steps } = bookingWorld();
    sandbox.register({
      name: "hang",
      description: "never answers",
      inputSchema: schema,
      capabilities: ["read"],
      handler: () => new Promise(() => undefined),
    });
    const result = await sandbox.executeSaga([
      steps[0] as SagaStep,
      { tool: "hang", args: { id: "h" }, timeoutMs: 20 },
    ]);
    assert.equal(result.status, "rolled-back");
    assert.equal(result.steps[1]?.result.decision, "timeout");
    assert.deepEqual(ledger, ["reserved:room-1", "released:room-1"]);
  });

  test("first-step failure rolls back nothing and still reports rolled-back", async () => {
    const { sandbox, steps } = bookingWorld();
    const result = await sandbox.executeSaga([steps[2] as SagaStep]);
    assert.equal(result.status, "rolled-back");
    assert.equal(result.failedStepIndex, 0);
    assert.deepEqual(result.compensations, []);
  });

  test("a completed step without compensation is named and marks rollback incomplete", async () => {
    const { sandbox, ledger, steps } = bookingWorld();
    const noUndo: SagaStep = { name: "charge-card", tool: "charge", args: { id: "pay-9" } };
    const result = await sandbox.executeSaga([steps[0] as SagaStep, noUndo, steps[2] as SagaStep]);
    assert.equal(result.status, "rollback-incomplete");
    assert.deepEqual(
      result.compensations.map((c) => [c.stepName, c.outcome]),
      [
        ["charge-card", "uncompensated"],
        ["reserve-room", "compensated"],
      ],
    );
    assert.deepEqual(ledger, ["reserved:room-1", "charged:pay-9", "released:room-1"]);
  });

  test("a failed compensation does not stop the remaining ones by default", async () => {
    const { sandbox, ledger, steps } = bookingWorld();
    sandbox.register({
      name: "refund_broken",
      description: "refund endpoint is down",
      inputSchema: schema,
      capabilities: ["write"],
      handler: () => {
        throw new ToolError("REFUND_DOWN", "refund endpoint is down");
      },
    });
    const broken: SagaStep = {
      ...(steps[1] as SagaStep),
      compensate: { tool: "refund_broken", args: { id: "pay-1" } },
    };
    const result = await sandbox.executeSaga([steps[0] as SagaStep, broken, steps[2] as SagaStep]);
    assert.equal(result.status, "rollback-incomplete");
    assert.deepEqual(
      result.compensations.map((c) => c.outcome),
      ["failed", "compensated"],
    );
    assert.equal(result.compensations[0]?.result?.errorCode, "REFUND_DOWN");
    assert.deepEqual(ledger, ["reserved:room-1", "charged:pay-1", "released:room-1"]);
  });

  test('compensation: "stop" halts rollback at the first failure', async () => {
    const { sandbox, ledger, steps } = bookingWorld();
    sandbox.register({
      name: "refund_broken",
      description: "refund endpoint is down",
      inputSchema: schema,
      capabilities: ["write"],
      handler: () => {
        throw new Error("down");
      },
    });
    const broken: SagaStep = {
      ...(steps[1] as SagaStep),
      compensate: { tool: "refund_broken", args: { id: "pay-1" } },
    };
    const result = await sandbox.executeSaga([steps[0] as SagaStep, broken, steps[2] as SagaStep], {
      compensation: "stop",
    });
    assert.equal(result.status, "rollback-incomplete");
    assert.deepEqual(
      result.compensations.map((c) => c.outcome),
      ["failed", "skipped"],
    );
    // The release was never attempted.
    assert.deepEqual(ledger, ["reserved:room-1", "charged:pay-1"]);
  });

  test("argsFrom derives compensation args from the completed step's output", async () => {
    const { sandbox, ledger, steps } = bookingWorld();
    const derived: SagaStep = {
      name: "reserve-room",
      tool: "reserve",
      args: { id: "room-7" },
      compensate: {
        tool: "release",
        argsFrom: (stepResult) => ({
          id: (stepResult.output as string).replace("reservation ", ""),
        }),
      },
    };
    const result = await sandbox.executeSaga([derived, steps[2] as SagaStep]);
    assert.equal(result.status, "rolled-back");
    assert.deepEqual(ledger, ["reserved:room-7", "released:room-7"]);
  });

  test("argsFrom throwing is a failed compensation, not a crash", async () => {
    const { sandbox, steps } = bookingWorld();
    const bad: SagaStep = {
      ...(steps[0] as SagaStep),
      compensate: {
        tool: "release",
        argsFrom: () => {
          throw new Error("output shape changed");
        },
      },
    };
    const result = await sandbox.executeSaga([bad, steps[2] as SagaStep]);
    assert.equal(result.status, "rollback-incomplete");
    assert.equal(result.compensations[0]?.outcome, "failed");
    assert.match(result.compensations[0]?.errorMessage ?? "", /output shape changed/);
    assert.equal(result.compensations[0]?.result, undefined);
  });

  test("compensations pass through the same gates: policy can deny one", async () => {
    const ledger: string[] = [];
    const sandbox = new ToolCallSandbox({
      capabilityPolicy: { capabilities: { write: "allow", read: "allow" }, tools: { refund: "deny" } },
    });
    const mk = (name: string): ToolDefinition => ({
      name,
      description: name,
      inputSchema: schema,
      capabilities: ["write"],
      handler: (args) => (ledger.push(`${name}:${String(args["id"])}`), name),
    });
    sandbox.register(mk("charge"));
    sandbox.register(mk("refund"));
    sandbox.register({
      name: "boom",
      description: "boom",
      inputSchema: schema,
      capabilities: ["read"],
      handler: () => {
        throw new Error("boom");
      },
    });
    const result = await sandbox.executeSaga([
      {
        tool: "charge",
        args: { id: "pay-1" },
        compensate: { tool: "refund", args: { id: "pay-1" } },
      },
      { tool: "boom", args: { id: "x" } },
    ]);
    assert.equal(result.status, "rollback-incomplete");
    assert.equal(result.compensations[0]?.outcome, "failed");
    assert.equal(result.compensations[0]?.result?.errorCode, "CAPABILITY_DENIED");
    assert.deepEqual(ledger, ["charge:pay-1"]);
  });

  test("session budget charges forward and compensating calls alike", async () => {
    const { sandbox, steps } = bookingWorld();
    sandbox.openSession("saga-session", { maxCalls: 4 });
    const result = await sandbox.executeSaga(steps, { sessionId: "saga-session" });
    // reserve + charge + ship + refund + release would be 5 calls;
    // the budget allows 4, so the last compensation is denied.
    assert.equal(sandbox.budgetSnapshot("saga-session")?.usedCalls, 4);
    assert.equal(result.compensations[0]?.outcome, "compensated");
    assert.equal(result.compensations[1]?.outcome, "failed");
    assert.equal(result.compensations[1]?.result?.errorCode, "BUDGET_EXHAUSTED");
    assert.equal(result.status, "rollback-incomplete");
  });

  test("every forward and compensating call lands in the audit log", async () => {
    const { sandbox, steps } = bookingWorld();
    await sandbox.executeSaga(steps);
    assert.deepEqual(
      sandbox.auditLog().map((e) => [e.tool, e.decision]),
      [
        ["reserve", "allow"],
        ["charge", "allow"],
        ["ship", "error"],
        ["refund", "allow"],
        ["release", "allow"],
      ],
    );
  });

  test("malformed sagas throw before any handler runs", async () => {
    const { sandbox, ledger, steps } = bookingWorld();
    const badSagas: unknown[] = [
      [],
      "not-an-array",
      [{ tool: "", args: {} }],
      [{ tool: "reserve", args: { id: "r" }, compensate: { tool: "" } }],
      [
        {
          tool: "reserve",
          args: { id: "r" },
          compensate: { tool: "release", args: {}, argsFrom: () => ({}) },
        },
      ],
      [{ tool: "reserve", args: { id: "r" }, timeoutMs: -1 }],
    ];
    for (const bad of badSagas) {
      await assert.rejects(
        sandbox.executeSaga(bad as SagaStep[]),
        (err: unknown) => err instanceof ToolError && err.code === "INVALID_SAGA",
      );
    }
    await assert.rejects(
      sandbox.executeSaga(steps, { compensation: "retry" as never }),
      (err: unknown) => err instanceof ToolError && err.code === "INVALID_SAGA",
    );
    assert.deepEqual(ledger, []);
    assert.deepEqual(sandbox.auditLog(), []);
  });
});
