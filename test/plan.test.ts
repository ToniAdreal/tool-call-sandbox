import assert from "node:assert/strict";
import { describe, test } from "node:test";
import {
  ToolCallSandbox,
  ToolError,
  type Schema,
  type ToolCapability,
  type ToolDefinition,
} from "../src/index.js";

const schema: Schema = {
  type: "object",
  required: ["id"],
  additionalProperties: false,
  properties: { id: { type: "string" } },
};

function tool(
  name: string,
  capabilities: ToolCapability[] | undefined,
  counter: { runs: number },
  extra: Partial<ToolDefinition> = {},
): ToolDefinition {
  return {
    name,
    description: `${name} test tool`,
    inputSchema: schema,
    ...(capabilities !== undefined ? { capabilities } : {}),
    handler: (args) => {
      counter.runs += 1;
      return `did ${name} ${String(args["id"])}`;
    },
    ...extra,
  };
}

describe("dry-run plan", () => {
  test("planning executes nothing, charges nothing, and asks no approver", () => {
    let approvals = 0;
    const sandbox = new ToolCallSandbox({
      approver: () => {
        approvals += 1;
        return true;
      },
    });
    const counter = { runs: 0 };
    sandbox.register(tool("lookup", ["read"], counter));
    sandbox.register(tool("delete_record", ["destructive"], counter));
    sandbox.openSession("s1", { maxCalls: 10, maxCostUnits: 10, maxOutputBytes: 100_000 });

    const plan = sandbox.plan(
      [
        { tool: "lookup", args: { id: "1" } },
        { tool: "delete_record", args: { id: "2" } },
      ],
      { sessionId: "s1" },
    );

    assert.deepEqual(
      plan.entries.map((entry) => entry.verdict),
      ["allow", "needs-approval"],
    );
    assert.equal(counter.runs, 0);
    assert.equal(approvals, 0);
    assert.deepEqual(sandbox.budgetSnapshot("s1"), {
      sessionId: "s1",
      usedCalls: 0,
      usedOutputBytes: 0,
      usedCostUnits: 0,
      remainingCalls: 10,
      remainingOutputBytes: 100_000,
      remainingCostUnits: 10,
    });
    assert.equal(sandbox.auditLog().length, 0);
    assert.equal(sandbox.planAuditLog().length, 2);
    assert.ok(sandbox.planAuditLog().every((entry) => entry.kind === "plan"));
  });

  test("allowlist, validation, and capability denials preview with execute codes", async () => {
    const sandbox = new ToolCallSandbox({
      capabilityPolicy: { tools: { export_all: "deny" } },
      approver: () => true,
    });
    const counter = { runs: 0 };
    sandbox.register(tool("lookup", ["read"], counter));
    sandbox.register(tool("export_all", ["read"], counter));

    const plan = sandbox.plan([
      { tool: "shell", args: { id: "1" } },
      { tool: "lookup", args: { id: 42 } },
      { tool: "export_all", args: { id: "1" } },
    ]);

    assert.deepEqual(
      plan.entries.map((entry) => [entry.verdict, entry.errorCode]),
      [
        ["deny", "TOOL_NOT_ALLOWED"],
        ["deny", "INVALID_ARGUMENTS"],
        ["deny", "CAPABILITY_DENIED"],
      ],
    );
    assert.ok((plan.entries[1]?.validationIssues?.length ?? 0) > 0);
    assert.ok(plan.entries.every((entry) => entry.estimated.calls === 0));

    // The same calls really executed deny with the same codes.
    for (const [index, call] of [
      ["shell", { id: "1" }],
      ["lookup", { id: 42 }],
      ["export_all", { id: "1" }],
    ].entries()) {
      const result = await sandbox.execute(call[0] as string, call[1]);
      assert.equal(result.decision, "deny");
      assert.equal(result.errorCode, plan.entries[index]?.errorCode);
    }
    assert.equal(counter.runs, 0);
  });

  test("needs-approval previews the gate; approval itself is not predicted", async () => {
    let approvals = 0;
    const sandbox = new ToolCallSandbox({
      approver: () => {
        approvals += 1;
        return { approved: true, approver: "ops-lead" };
      },
    });
    const counter = { runs: 0 };
    sandbox.register(tool("delete_record", ["destructive"], counter));

    const plan = sandbox.plan([{ tool: "delete_record", args: { id: "1" } }]);
    assert.equal(plan.entries[0]?.verdict, "needs-approval");
    assert.equal(plan.entries[0]?.needsApproval, true);
    assert.equal(plan.entries[0]?.approvalAvailable, true);
    assert.deepEqual(plan.entries[0]?.capabilities, ["destructive"]);
    assert.equal(approvals, 0);

    const result = await sandbox.execute("delete_record", { id: "1" });
    assert.equal(result.ok, true);
    assert.equal(approvals, 1);
    assert.equal(counter.runs, 1);
  });

  test("needs-approval with no approver names the fail-closed execution code", async () => {
    const sandbox = new ToolCallSandbox({ capabilityPolicy: {} });
    const counter = { runs: 0 };
    sandbox.register(tool("delete_record", ["destructive"], counter));

    const plan = sandbox.plan([{ tool: "delete_record", args: { id: "1" } }]);
    assert.equal(plan.entries[0]?.verdict, "needs-approval");
    assert.equal(plan.entries[0]?.approvalAvailable, false);
    assert.match(plan.entries[0]?.reason ?? "", /APPROVAL_UNAVAILABLE/);

    const result = await sandbox.execute("delete_record", { id: "1" });
    assert.equal(result.errorCode, "APPROVAL_UNAVAILABLE");
    assert.equal(counter.runs, 0);
  });

  test("budget simulation is cumulative and matches sequential execution", async () => {
    const sandbox = new ToolCallSandbox();
    const counter = { runs: 0 };
    sandbox.register(tool("lookup", ["read"], counter));
    sandbox.openSession("s1", { maxCalls: 2 });
    const calls = [1, 2, 3].map((n) => ({ tool: "lookup", args: { id: String(n) } }));

    const plan = sandbox.plan(calls, { sessionId: "s1" });
    assert.deepEqual(
      plan.entries.map((entry) => entry.verdict),
      ["allow", "allow", "deny"],
    );
    assert.equal(plan.entries[2]?.errorCode, "BUDGET_EXHAUSTED");
    assert.equal(plan.entries[2]?.budgetDimension, "calls");
    assert.equal(plan.entries[1]?.projectedBudget?.remainingCalls, 0);
    assert.equal(plan.sessions[0]?.usedCalls, 2);
    assert.equal(sandbox.budgetSnapshot("s1")?.usedCalls, 0);

    const decisions: string[] = [];
    for (const call of calls) {
      const result = await sandbox.execute(call.tool, call.args, { sessionId: "s1" });
      decisions.push(result.decision);
    }
    assert.deepEqual(decisions, ["allow", "allow", "deny"]);
  });

  test("cost simulation lands exactly on the limit, then denies", () => {
    const sandbox = new ToolCallSandbox();
    const counter = { runs: 0 };
    sandbox.register(tool("search", ["read"], counter, { costUnits: 5 }));
    sandbox.openSession("s1", { maxCostUnits: 10 });

    const plan = sandbox.plan(
      [1, 2, 3].map((n) => ({ tool: "search", args: { id: String(n) } })),
      { sessionId: "s1" },
    );
    assert.deepEqual(
      plan.entries.map((entry) => entry.verdict),
      ["allow", "allow", "deny"],
    );
    assert.equal(plan.entries[2]?.budgetDimension, "costUnits");
    assert.equal(plan.summary.estimatedCostUnits, 10);
    assert.equal(plan.summary.estimatedCalls, 2);
    assert.equal(sandbox.budgetSnapshot("s1")?.usedCostUnits, 0);
  });

  test("output-byte estimate is the cap tightened to the remaining allowance", () => {
    const sandbox = new ToolCallSandbox();
    const counter = { runs: 0 };
    sandbox.register(tool("lookup", ["read"], counter, { maxOutputBytes: 6 }));
    sandbox.openSession("s1", { maxOutputBytes: 10 });

    const plan = sandbox.plan(
      [1, 2, 3].map((n) => ({ tool: "lookup", args: { id: String(n) } })),
      { sessionId: "s1" },
    );
    assert.deepEqual(
      plan.entries.map((entry) => entry.estimated.outputBytesCap),
      [6, 4, 0],
    );
    assert.equal(plan.entries[2]?.verdict, "deny");
    assert.equal(plan.entries[2]?.budgetDimension, "outputBytes");
    assert.equal(plan.summary.estimatedOutputBytesCap, 10);
    assert.equal(plan.sessions[0]?.remainingOutputBytes, 0);
  });

  test("unknown session denies and keeps the approval flag visible", () => {
    const sandbox = new ToolCallSandbox({ approver: () => true });
    const counter = { runs: 0 };
    sandbox.register(tool("delete_record", ["destructive"], counter));

    const plan = sandbox.plan(
      [{ tool: "delete_record", args: { id: "1" } }],
      { sessionId: "never-opened" },
    );
    assert.equal(plan.entries[0]?.verdict, "deny");
    assert.equal(plan.entries[0]?.errorCode, "SESSION_NOT_FOUND");
    assert.equal(plan.entries[0]?.needsApproval, true);
    assert.equal(plan.sessions.length, 0);
  });

  test("malformed entries deny per call; a non-array batch throws", () => {
    const sandbox = new ToolCallSandbox();
    const counter = { runs: 0 };
    sandbox.register(tool("lookup", ["read"], counter));

    const plan = sandbox.plan([
      { tool: "", args: {} },
      { tool: "lookup", args: { id: "1" }, maxOutputBytes: -1 },
      { tool: "lookup", args: { id: "1" } },
    ]);
    assert.deepEqual(
      plan.entries.map((entry) => [entry.verdict, entry.errorCode]),
      [
        ["deny", "MALFORMED_CALL"],
        ["deny", "MALFORMED_CALL"],
        ["allow", undefined],
      ],
    );
    assert.throws(
      () => sandbox.plan("lookup" as never),
      (err: unknown) => err instanceof ToolError && err.code === "INVALID_PLAN",
    );
  });

  test("summary counts and estimates recompute from the entries", () => {
    const sandbox = new ToolCallSandbox({ approver: () => true });
    const counter = { runs: 0 };
    sandbox.register(tool("lookup", ["read"], counter, { costUnits: 2, maxOutputBytes: 100 }));
    sandbox.register(tool("delete_record", ["destructive"], counter, { costUnits: 3 }));

    const plan = sandbox.plan([
      { tool: "lookup", args: { id: "1" } },
      { tool: "delete_record", args: { id: "1" } },
      { tool: "shell", args: { id: "1" } },
    ]);
    assert.deepEqual(plan.summary, {
      total: 3,
      allow: 1,
      deny: 1,
      needsApproval: 1,
      estimatedCalls: 2,
      estimatedCostUnits: 5,
      estimatedOutputBytesCap: 100 + 8_192,
    });
  });

  test("plan audit is separate, sequenced, and defensively copied", () => {
    const sandbox = new ToolCallSandbox();
    const counter = { runs: 0 };
    sandbox.register(tool("lookup", ["read"], counter));

    const first = sandbox.plan([{ tool: "lookup", args: { id: "1" } }]);
    const second = sandbox.plan([{ tool: "shell", args: { id: "1" } }]);
    assert.equal(first.entries[0]?.auditSeq, 1);
    assert.equal(second.entries[0]?.auditSeq, 2);
    assert.equal(sandbox.auditLog().length, 0);

    const log = sandbox.planAuditLog();
    assert.deepEqual(
      log.map((entry) => [entry.seq, entry.kind, entry.verdict]),
      [
        [1, "plan", "allow"],
        [2, "plan", "deny"],
      ],
    );
    const ndjson = sandbox.planAuditNdjson().split("\n").map((line) => JSON.parse(line));
    assert.equal(ndjson[0].kind, "plan");

    const firstEntry = log[0];
    assert.ok(firstEntry);
    firstEntry.estimated.calls = 99;
    assert.equal(sandbox.planAuditLog()[0]?.estimated.calls, 1);
  });

  test("with the capability gate disabled, destructive tools preview as allow", () => {
    const sandbox = new ToolCallSandbox();
    const counter = { runs: 0 };
    sandbox.register(tool("delete_record", undefined, counter));

    const plan = sandbox.plan([{ tool: "delete_record", args: { id: "1" } }]);
    assert.equal(plan.entries[0]?.verdict, "allow");
    assert.equal(plan.entries[0]?.needsApproval, false);
    assert.equal(plan.entries[0]?.capabilities, undefined);
  });

  test("per-call session overrides the batch session; both project", () => {
    const sandbox = new ToolCallSandbox();
    const counter = { runs: 0 };
    sandbox.register(tool("lookup", ["read"], counter));
    sandbox.openSession("a", { maxCalls: 1 });
    sandbox.openSession("b", { maxCalls: 5 });

    const plan = sandbox.plan(
      [
        { tool: "lookup", args: { id: "1" } },
        { tool: "lookup", args: { id: "2" }, sessionId: "b" },
        { tool: "lookup", args: { id: "3" } },
      ],
      { sessionId: "a" },
    );
    assert.deepEqual(
      plan.entries.map((entry) => entry.verdict),
      ["allow", "allow", "deny"],
    );
    assert.deepEqual(
      plan.sessions.map((session) => [session.sessionId, session.usedCalls]),
      [
        ["a", 1],
        ["b", 1],
      ],
    );
  });

  test("plan reasons are secret-scrubbed and the scrub is audited", () => {
    const sandbox = new ToolCallSandbox();
    const secret = "supersecretvalue123";
    const plan = sandbox.plan([{ tool: `x api_key=${secret}`, args: {} }]);
    assert.equal(plan.entries[0]?.verdict, "deny");
    assert.ok(!(plan.entries[0]?.reason ?? "").includes(secret));
    assert.ok((sandbox.planAuditLog()[0]?.redactions.total ?? 0) > 0);
  });

  test("concurrency saturation is reported, not folded into verdicts", async () => {
    const sandbox = new ToolCallSandbox({ maxConcurrent: 1 });
    let release: (() => void) | undefined;
    sandbox.register({
      name: "slow",
      description: "blocks until released",
      capabilities: ["read"],
      inputSchema: schema,
      handler: () =>
        new Promise<string>((resolve) => {
          release = () => resolve("done");
        }),
    });
    const running = sandbox.execute("slow", { id: "1" });
    // Let the handler start and take the only slot.
    await new Promise((resolve) => setTimeout(resolve, 10));

    const plan = sandbox.plan([{ tool: "slow", args: { id: "2" } }]);
    assert.equal(plan.entries[0]?.verdict, "allow");
    assert.deepEqual(plan.concurrency, { active: 1, maxConcurrent: 1, saturated: true });

    release?.();
    const result = await running;
    assert.equal(result.ok, true);
  });
});
