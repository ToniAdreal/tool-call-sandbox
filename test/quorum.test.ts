import assert from "node:assert/strict";
import { describe, test } from "node:test";
import {
  ToolCallSandbox,
  ToolError,
  type ApprovalRequest,
  type Schema,
  type ToolDefinition,
} from "../src/index.js";

const schema: Schema = {
  type: "object",
  required: ["id"],
  additionalProperties: false,
  properties: { id: { type: "string" } },
};

function destructive(counter: { runs: number }, name = "delete_it"): ToolDefinition {
  return {
    name,
    description: `${name} test tool`,
    capabilities: ["destructive"],
    inputSchema: schema,
    handler: (args) => {
      counter.runs += 1;
      return `did ${name} ${String(args["id"])}`;
    },
  };
}

const QUORUM_2_OF_3 = {
  capabilities: {
    destructive: { required: 2, approvers: ["alice", "bob", "carol"], windowMs: 5_000 },
  },
};

describe("m-of-n quorum approval", () => {
  test("reaching m distinct approvals executes; every eligible approver is asked once", async () => {
    const requests: ApprovalRequest[] = [];
    const sandbox = new ToolCallSandbox({
      capabilityPolicy: { quorum: QUORUM_2_OF_3 },
      approver: (request) => {
        requests.push(request);
        const asked = request.quorum?.approver;
        // Carol never answers: m=2 must not wait for her.
        if (asked === "carol") return new Promise<boolean>(() => undefined);
        return { approved: true, approver: asked ?? "alice", reason: `ok from ${asked}` };
      },
    });
    const counter = { runs: 0 };
    sandbox.register(destructive(counter));
    const result = await sandbox.execute("delete_it", { id: "rec-secret-1" });
    assert.equal(result.ok, true);
    assert.equal(counter.runs, 1);
    assert.deepEqual(
      requests.map((request) => request.quorum?.approver).sort(),
      ["alice", "bob", "carol"],
    );
    for (const request of requests) {
      assert.equal(request.quorum?.required, 2);
      assert.deepEqual(request.quorum?.eligibleApprovers, ["alice", "bob", "carol"]);
      assert.equal(request.quorum?.windowMs, 5_000);
      assert.ok(!JSON.stringify(request).includes("rec-secret-1"), "no argument values");
    }
    const quorum = result.approval?.quorum;
    assert.equal(result.approval?.outcome, "approved");
    assert.equal(quorum?.approvalsCounted, 2);
    assert.equal(quorum?.decisions.length, 2);
    // Audit recompute: counted decisions are distinct normalized identities.
    const counted = (quorum?.decisions ?? []).filter((decision) => decision.counted);
    assert.equal(
      new Set(counted.map((decision) => decision.approver.trim().toLowerCase())).size,
      quorum?.approvalsCounted,
    );
    const entry = sandbox.auditLog()[0];
    assert.equal(entry?.approval?.quorum?.approvalsCounted, 2);
    // Audit copies are deep: mutating one cannot rewrite history.
    entry?.approval?.quorum?.decisions.push({
      approver: "mallory",
      approved: true,
      decidedAt: "now",
      counted: true,
    });
    assert.equal(sandbox.auditLog()[0]?.approval?.quorum?.decisions.length, 2);
  });

  test("bare boolean verdicts count as the approver the ask was addressed to", async () => {
    const sandbox = new ToolCallSandbox({
      capabilityPolicy: {
        quorum: { tools: { delete_it: { required: 2, approvers: ["alice", "bob"] } } },
      },
      approver: () => true,
    });
    const counter = { runs: 0 };
    sandbox.register(destructive(counter));
    const result = await sandbox.execute("delete_it", { id: "1" });
    assert.equal(result.ok, true);
    assert.deepEqual(
      result.approval?.quorum?.decisions.map((decision) => decision.approver).sort(),
      ["alice", "bob"],
    );
  });

  test("the same identity under case/whitespace variants never counts twice", async () => {
    const sandbox = new ToolCallSandbox({
      capabilityPolicy: { quorum: QUORUM_2_OF_3 },
      approver: () => ({ approved: true, approver: "  ALICE " }),
    });
    const counter = { runs: 0 };
    sandbox.register(destructive(counter));
    const result = await sandbox.execute("delete_it", { id: "1" });
    assert.equal(result.ok, false);
    assert.equal(result.errorCode, "APPROVAL_QUORUM_NOT_REACHED");
    assert.equal(counter.runs, 0);
    const quorum = result.approval?.quorum;
    assert.equal(quorum?.approvalsCounted, 1);
    assert.equal(quorum?.decisions.filter((decision) => decision.duplicate).length, 2);
  });

  test("any eligible veto denies immediately without waiting for the rest", async () => {
    let releaseCarol: ((value: boolean) => void) | undefined;
    const sandbox = new ToolCallSandbox({
      capabilityPolicy: { quorum: QUORUM_2_OF_3 },
      approver: (request) => {
        const asked = request.quorum?.approver;
        if (asked === "carol") {
          return new Promise<boolean>((resolve) => {
            releaseCarol = resolve;
          });
        }
        if (asked === "bob") {
          return { approved: false, approver: "bob", reason: "freeze window" };
        }
        return { approved: true, approver: "alice" };
      },
    });
    const counter = { runs: 0 };
    sandbox.register(destructive(counter));
    const result = await sandbox.execute("delete_it", { id: "1" });
    assert.equal(result.errorCode, "APPROVAL_VETOED");
    assert.equal(result.approval?.outcome, "vetoed");
    assert.equal(result.approval?.approver, "bob");
    assert.equal(result.approval?.reason, "freeze window");
    assert.equal(counter.runs, 0);
    releaseCarol?.(true);
    await new Promise((resolve) => setTimeout(resolve, 20));
    assert.equal(counter.runs, 0, "a late approval after veto does not execute");
  });

  test("window expiry before m fails closed with APPROVAL_QUORUM_TIMEOUT", async () => {
    let release: Array<(value: boolean) => void> = [];
    const sandbox = new ToolCallSandbox({
      capabilityPolicy: {
        quorum: {
          capabilities: {
            destructive: { required: 2, approvers: ["alice", "bob", "carol"], windowMs: 40 },
          },
        },
      },
      approver: (request) => {
        if (request.quorum?.approver === "alice") return true;
        return new Promise<boolean>((resolve) => release.push(resolve));
      },
    });
    const counter = { runs: 0 };
    sandbox.register(destructive(counter));
    const result = await sandbox.execute("delete_it", { id: "1" });
    assert.equal(result.errorCode, "APPROVAL_QUORUM_TIMEOUT");
    assert.equal(result.approval?.outcome, "timeout");
    assert.equal(result.approval?.quorum?.approvalsCounted, 1);
    assert.equal(counter.runs, 0);
    for (const resolve of release) resolve(true);
    release = [];
    await new Promise((resolve) => setTimeout(resolve, 20));
    assert.equal(counter.runs, 0, "late approvals after expiry do not execute");
  });

  test("a decision from an ineligible approver is a named fail-closed denial", async () => {
    const sandbox = new ToolCallSandbox({
      capabilityPolicy: { quorum: QUORUM_2_OF_3 },
      approver: (request) =>
        request.quorum?.approver === "alice"
          ? { approved: true, approver: "mallory" }
          : new Promise<boolean>(() => undefined),
    });
    const counter = { runs: 0 };
    sandbox.register(destructive(counter));
    const result = await sandbox.execute("delete_it", { id: "1" });
    assert.equal(result.errorCode, "APPROVAL_QUORUM_INELIGIBLE");
    assert.equal(result.approval?.approver, "mallory");
    assert.equal(result.approval?.quorum?.decisions[0]?.ineligible, true);
    assert.equal(result.approval?.quorum?.approvalsCounted, 0);
    assert.equal(counter.runs, 0);
  });

  test("approver error and malformed verdicts fail closed inside a quorum", async () => {
    for (const approver of [
      () => {
        throw new Error("review queue down");
      },
      () => "yes" as never,
    ]) {
      const sandbox = new ToolCallSandbox({
        capabilityPolicy: { quorum: QUORUM_2_OF_3 },
        approver,
      });
      const counter = { runs: 0 };
      sandbox.register(destructive(counter));
      const result = await sandbox.execute("delete_it", { id: "1" });
      assert.equal(result.errorCode, "APPROVAL_ERROR");
      assert.equal(result.approval?.quorum?.required, 2);
      assert.equal(counter.runs, 0);
    }
  });

  test("quorum with no approver configured fails closed as unavailable", async () => {
    const sandbox = new ToolCallSandbox({
      capabilityPolicy: { quorum: QUORUM_2_OF_3 },
    });
    const counter = { runs: 0 };
    sandbox.register(destructive(counter));
    const result = await sandbox.execute("delete_it", { id: "1" });
    assert.equal(result.errorCode, "APPROVAL_UNAVAILABLE");
    assert.equal(counter.runs, 0);
  });

  test("a quorum tightens an allow policy and per-tool quorum wins over capability quorum", async () => {
    const asked: string[] = [];
    const sandbox = new ToolCallSandbox({
      capabilityPolicy: {
        capabilities: { destructive: "allow" },
        quorum: {
          capabilities: {
            destructive: { required: 2, approvers: ["alice", "bob", "carol"] },
          },
          tools: { pay_it: { required: 1, approvers: ["dave"] } },
        },
      },
      approver: (request) => {
        asked.push(`${request.tool}:${request.quorum?.approver}`);
        return true;
      },
    });
    const counter = { runs: 0 };
    sandbox.register(destructive(counter));
    sandbox.register(destructive(counter, "pay_it"));
    assert.equal((await sandbox.execute("delete_it", { id: "1" })).ok, true);
    assert.equal((await sandbox.execute("pay_it", { id: "1" })).ok, true);
    assert.deepEqual(asked.sort(), [
      "delete_it:alice",
      "delete_it:bob",
      "delete_it:carol",
      "pay_it:dave",
    ]);
    const pay = sandbox.auditLog().find((entry) => entry.tool === "pay_it");
    assert.equal(pay?.approval?.quorum?.required, 1);
    assert.deepEqual(pay?.approval?.quorum?.eligibleApprovers, ["dave"]);
  });

  test("invalid quorum policies are rejected at construction", () => {
    const bad: unknown[] = [
      { required: 4, approvers: ["a", "b", "c"] },
      { required: 0, approvers: ["a"] },
      { required: 1.5, approvers: ["a", "b"] },
      { required: 1, approvers: [] },
      { required: 1, approvers: ["alice", " Alice "] },
      { required: 1, approvers: ["a"], windowMs: 0 },
      { required: 1, approvers: ["a"], surprise: true },
      { required: 1, approvers: [""] },
    ];
    for (const quorum of bad) {
      assert.throws(
        () =>
          new ToolCallSandbox({
            capabilityPolicy: {
              quorum: { capabilities: { destructive: quorum as never } },
            },
          }),
        (err: unknown) => err instanceof ToolError && err.code === "INVALID_POLICY",
      );
    }
  });

  test("retry attempts reuse the quorum grant instead of asking again", async () => {
    let asks = 0;
    let handlerRuns = 0;
    const sandbox = new ToolCallSandbox({
      capabilityPolicy: {
        quorum: { tools: { delete_it: { required: 2, approvers: ["alice", "bob"] } } },
      },
      approver: () => {
        asks += 1;
        return true;
      },
      sleep: async () => undefined,
    });
    sandbox.register({
      name: "delete_it",
      description: "Flaky destructive tool.",
      capabilities: ["destructive"],
      idempotent: true,
      inputSchema: schema,
      resilience: { retry: { maxAttempts: 2, initialDelayMs: 1, jitter: "none" } },
      handler: () => {
        handlerRuns += 1;
        if (handlerRuns === 1) throw new Error("transient upstream failure");
        return "deleted";
      },
    });
    const result = await sandbox.execute("delete_it", { id: "1" });
    assert.equal(result.ok, true);
    assert.equal(result.resilience?.attempts, 2);
    assert.equal(asks, 2, "quorum asked once, before the first attempt only");
    const entries = sandbox.auditLog();
    assert.equal(entries.length, 2);
    assert.equal(entries[0]?.approval?.quorum?.grantReused, undefined);
    assert.equal(entries[1]?.approval?.quorum?.grantReused, true);
    assert.equal(entries[1]?.approval?.quorum?.approvalsCounted, 2);
  });

  test("plan previews quorum terms without asking any approver", () => {
    let asks = 0;
    const sandbox = new ToolCallSandbox({
      capabilityPolicy: { quorum: QUORUM_2_OF_3 },
      approver: () => {
        asks += 1;
        return true;
      },
    });
    const counter = { runs: 0 };
    sandbox.register(destructive(counter));
    const plan = sandbox.plan([{ tool: "delete_it", args: { id: "1" } }]);
    assert.equal(plan.entries[0]?.verdict, "needs-approval");
    assert.deepEqual(plan.entries[0]?.approvalQuorum, {
      required: 2,
      eligibleApprovers: ["alice", "bob", "carol"],
      windowMs: 5_000,
    });
    assert.match(plan.entries[0]?.reason ?? "", /2-of-3 quorum approval within 5000ms/);
    assert.equal(asks, 0);
    assert.equal(counter.runs, 0);
  });

  test("a streaming handler is quorum-gated before the first chunk", async () => {
    let asks = 0;
    async function* chunks(): AsyncGenerator<string> {
      yield "alpha ";
      yield "beta";
    }
    const sandbox = new ToolCallSandbox({
      capabilityPolicy: {
        quorum: { tools: { export_it: { required: 1, approvers: ["alice"] } } },
      },
      approver: () => {
        asks += 1;
        return { approved: false, approver: "alice", reason: "not today" };
      },
    });
    sandbox.register({
      name: "export_it",
      description: "Streaming export.",
      capabilities: ["destructive"],
      inputSchema: schema,
      handler: () => chunks(),
    });
    const seen: string[] = [];
    let finalCode: string | undefined;
    for await (const event of sandbox.executeStream("export_it", { id: "1" })) {
      if (event.type === "chunk") seen.push(event.chunk.text);
      else finalCode = event.result.errorCode;
    }
    assert.equal(asks, 1);
    assert.deepEqual(seen, []);
    assert.equal(finalCode, "APPROVAL_VETOED");
  });
});
