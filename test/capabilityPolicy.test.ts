import assert from "node:assert/strict";
import { describe, test } from "node:test";
import {
  ToolCallSandbox,
  ToolError,
  createCalculatorTool,
  createHttpGetTool,
  createReadFileTool,
  hashArgs,
  type ApprovalRequest,
  type ToolCapability,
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
  name: string,
  capabilities: ToolCapability[] | undefined,
  counter: { runs: number },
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
  };
}

describe("capability policy and approval gate", () => {
  test("read tools run without approval when the gate is enabled", async () => {
    let approvals = 0;
    const sandbox = new ToolCallSandbox({
      approver: () => {
        approvals += 1;
        return true;
      },
    });
    const counter = { runs: 0 };
    sandbox.register(tool("lookup", ["read"], counter));
    const result = await sandbox.execute("lookup", { id: "1" });
    assert.equal(result.ok, true);
    assert.equal(counter.runs, 1);
    assert.equal(approvals, 0);
    assert.deepEqual(result.capabilities, ["read"]);
    assert.equal(result.approval, undefined);
    assert.deepEqual(sandbox.auditLog()[0]?.capabilities, ["read"]);
  });

  test("undeclared tools are destructive and go through approval", async () => {
    const requests: ApprovalRequest[] = [];
    const sandbox = new ToolCallSandbox({
      approver: (request) => {
        requests.push(request);
        return { approved: true, approver: "ops-lead", reason: "ticket 42" };
      },
    });
    const counter = { runs: 0 };
    sandbox.register(tool("mystery", undefined, counter));
    sandbox.openSession("s1", { maxCalls: 5 });
    const result = await sandbox.execute("mystery", { id: "9" }, { sessionId: "s1" });
    assert.equal(result.ok, true);
    assert.equal(counter.runs, 1);
    assert.equal(requests.length, 1);
    assert.equal(requests[0]?.tool, "mystery");
    assert.deepEqual(requests[0]?.capabilities, ["destructive"]);
    assert.equal(requests[0]?.sessionId, "s1");
    assert.equal(requests[0]?.argsHash, hashArgs({ id: "9" }));
    const entry = sandbox.auditLog()[0];
    assert.equal(entry?.approval?.outcome, "approved");
    assert.equal(entry?.approval?.approver, "ops-lead");
    assert.equal(entry?.approval?.reason, "ticket 42");
    assert.equal(entry?.approval?.argsHash, entry?.argsHash);
    assert.equal(result.approval?.outcome, "approved");
  });

  test("deny capability never runs the handler", async () => {
    const sandbox = new ToolCallSandbox({
      capabilityPolicy: { capabilities: { network: "deny" } },
      approver: () => true,
    });
    const counter = { runs: 0 };
    sandbox.register(tool("fetch_it", ["network"], counter));
    const result = await sandbox.execute("fetch_it", { id: "1" });
    assert.equal(result.ok, false);
    assert.equal(result.decision, "deny");
    assert.equal(result.errorCode, "CAPABILITY_DENIED");
    assert.equal(counter.runs, 0);
    assert.equal(sandbox.auditLog()[0]?.approval?.action, "deny");
    assert.equal(sandbox.auditLog()[0]?.approval?.outcome, "denied");
  });

  test("approval refusal never runs the handler and is audited with approver", async () => {
    const sandbox = new ToolCallSandbox({
      approver: () => ({ approved: false, approver: "ops-lead", reason: "not now" }),
    });
    const counter = { runs: 0 };
    sandbox.register(tool("delete_it", ["destructive"], counter));
    const result = await sandbox.execute("delete_it", { id: "1" });
    assert.equal(result.errorCode, "APPROVAL_DENIED");
    assert.equal(counter.runs, 0);
    const entry = sandbox.auditLog()[0];
    assert.equal(entry?.approval?.outcome, "denied");
    assert.equal(entry?.approval?.approver, "ops-lead");
    assert.equal(entry?.approval?.reason, "not now");
    assert.equal(entry?.approval?.argsHash, hashArgs({ id: "1" }));
  });

  test("approval timeout fails closed and a late approval does not execute", async () => {
    let release: ((value: boolean) => void) | undefined;
    const sandbox = new ToolCallSandbox({
      approvalTimeoutMs: 20,
      approver: () =>
        new Promise<boolean>((resolve) => {
          release = resolve;
        }),
    });
    const counter = { runs: 0 };
    sandbox.register(tool("delete_it", ["destructive"], counter));
    const result = await sandbox.execute("delete_it", { id: "1" });
    assert.equal(result.errorCode, "APPROVAL_TIMEOUT");
    assert.equal(counter.runs, 0);
    assert.equal(sandbox.auditLog()[0]?.approval?.outcome, "timeout");
    release?.(true);
    await new Promise((resolve) => setTimeout(resolve, 30));
    assert.equal(counter.runs, 0);
  });

  test("per-tool override tightens but never loosens (strictest wins)", async () => {
    let approvals = 0;
    const sandbox = new ToolCallSandbox({
      capabilityPolicy: {
        capabilities: { read: "allow", network: "deny" },
        tools: { lookup: "requireApproval", fetch_it: "allow" },
      },
      approver: () => {
        approvals += 1;
        return true;
      },
    });
    const readCounter = { runs: 0 };
    const netCounter = { runs: 0 };
    sandbox.register(tool("lookup", ["read"], readCounter));
    sandbox.register(tool("fetch_it", ["network"], netCounter));
    const read = await sandbox.execute("lookup", { id: "1" });
    assert.equal(read.ok, true);
    assert.equal(approvals, 1, "per-tool requireApproval tightened a read tool");
    const net = await sandbox.execute("fetch_it", { id: "1" });
    assert.equal(net.errorCode, "CAPABILITY_DENIED", "per-tool allow cannot loosen a deny");
    assert.equal(netCounter.runs, 0);
  });

  test("multi-capability tools take the strictest capability action", async () => {
    const sandbox = new ToolCallSandbox({
      capabilityPolicy: { capabilities: { read: "allow", write: "deny" } },
      approver: () => true,
    });
    const counter = { runs: 0 };
    sandbox.register(tool("sync", ["read", "write"], counter));
    const result = await sandbox.execute("sync", { id: "1" });
    assert.equal(result.errorCode, "CAPABILITY_DENIED");
    assert.equal(counter.runs, 0);
    assert.deepEqual(result.capabilities, ["read", "write"]);
  });

  test("requireApproval with no approver fails closed", async () => {
    const sandbox = new ToolCallSandbox({
      capabilityPolicy: { capabilities: { destructive: "requireApproval" } },
    });
    const counter = { runs: 0 };
    sandbox.register(tool("delete_it", ["destructive"], counter));
    const result = await sandbox.execute("delete_it", { id: "1" });
    assert.equal(result.errorCode, "APPROVAL_UNAVAILABLE");
    assert.equal(counter.runs, 0);
    assert.equal(sandbox.auditLog()[0]?.approval?.outcome, "unavailable");
  });

  test("approver throwing fails closed", async () => {
    const sandbox = new ToolCallSandbox({
      approver: () => {
        throw new Error("review queue down");
      },
    });
    const counter = { runs: 0 };
    sandbox.register(tool("delete_it", ["destructive"], counter));
    const result = await sandbox.execute("delete_it", { id: "1" });
    assert.equal(result.errorCode, "APPROVAL_ERROR");
    assert.equal(counter.runs, 0);
    assert.equal(sandbox.auditLog()[0]?.approval?.outcome, "error");
  });

  test("malformed approver verdict fails closed", async () => {
    const sandbox = new ToolCallSandbox({
      // Deliberately malformed verdict from an untyped approver.
      approver: () => "yes" as never,
    });
    const counter = { runs: 0 };
    sandbox.register(tool("delete_it", ["destructive"], counter));
    const result = await sandbox.execute("delete_it", { id: "1" });
    assert.equal(result.errorCode, "APPROVAL_ERROR");
    assert.equal(counter.runs, 0);
  });

  test("bare boolean approver verdicts work both ways", async () => {
    const counter = { runs: 0 };
    const yes = new ToolCallSandbox({ approver: () => true });
    yes.register(tool("delete_it", ["destructive"], counter));
    assert.equal((await yes.execute("delete_it", { id: "1" })).ok, true);
    const no = new ToolCallSandbox({ approver: async () => false });
    no.register(tool("delete_it", ["destructive"], counter));
    assert.equal((await no.execute("delete_it", { id: "1" })).errorCode, "APPROVAL_DENIED");
    assert.equal(counter.runs, 1);
  });

  test("without policy or approver, behavior is unchanged (gate opt-in)", async () => {
    const sandbox = new ToolCallSandbox();
    const counter = { runs: 0 };
    sandbox.register(tool("mystery", undefined, counter));
    const result = await sandbox.execute("mystery", { id: "1" });
    assert.equal(result.ok, true);
    assert.equal(counter.runs, 1);
    assert.equal(result.capabilities, undefined);
    assert.equal(sandbox.auditLog()[0]?.capabilities, undefined);
  });

  test("approval denial charges no session budget", async () => {
    const sandbox = new ToolCallSandbox({ approver: () => false });
    const counter = { runs: 0 };
    sandbox.register(tool("delete_it", ["destructive"], counter));
    sandbox.openSession("s1", { maxCalls: 1, maxCostUnits: 1 });
    const denied = await sandbox.execute("delete_it", { id: "1" }, { sessionId: "s1" });
    assert.equal(denied.errorCode, "APPROVAL_DENIED");
    assert.equal(denied.budget?.usedCalls, 0);
    assert.equal(sandbox.budgetSnapshot("s1")?.usedCalls, 0);
    assert.equal(sandbox.auditLog()[0]?.budget?.chargedCalls, 0);
  });

  test("invalid capability declarations are rejected at register time", () => {
    const sandbox = new ToolCallSandbox();
    const counter = { runs: 0 };
    assert.throws(
      () => sandbox.register(tool("a", [], counter)),
      (err: unknown) => err instanceof ToolError && err.code === "INVALID_TOOL",
    );
    assert.throws(
      () => sandbox.register(tool("b", ["shell" as ToolCapability], counter)),
      (err: unknown) => err instanceof ToolError && err.code === "INVALID_TOOL",
    );
  });

  test("invalid policy and approval options are rejected at construction", () => {
    assert.throws(
      () =>
        new ToolCallSandbox({
          capabilityPolicy: { capabilities: { shell: "allow" } as never },
        }),
      (err: unknown) => err instanceof ToolError && err.code === "INVALID_POLICY",
    );
    assert.throws(
      () =>
        new ToolCallSandbox({
          capabilityPolicy: { tools: { x: "maybe" } as never },
        }),
      (err: unknown) => err instanceof ToolError && err.code === "INVALID_POLICY",
    );
    assert.throws(
      () => new ToolCallSandbox({ approvalTimeoutMs: 0 }),
      (err: unknown) => err instanceof ToolError && err.code === "INVALID_OPTION",
    );
    assert.throws(
      () => new ToolCallSandbox({ approver: "ops" as never }),
      (err: unknown) => err instanceof ToolError && err.code === "INVALID_OPTION",
    );
  });

  test("listTools reports normalized capabilities, undeclared as destructive", () => {
    const sandbox = new ToolCallSandbox();
    const counter = { runs: 0 };
    sandbox.register(tool("sync", ["write", "read", "write"], counter));
    sandbox.register(tool("mystery", undefined, counter));
    const listed = sandbox.listTools();
    assert.deepEqual(listed[0]?.capabilities, ["read", "write"]);
    assert.deepEqual(listed[1]?.capabilities, ["destructive"]);
    // Mutating the listed copy does not reclassify the tool.
    listed[1]?.capabilities.push("read");
    assert.deepEqual(sandbox.listTools()[1]?.capabilities, ["destructive"]);
  });

  test("bundled example tools declare their capabilities", () => {
    assert.deepEqual(createReadFileTool("/tmp").capabilities, ["read"]);
    assert.deepEqual(createCalculatorTool().capabilities, ["read"]);
    assert.deepEqual(createHttpGetTool({ allowedHosts: ["example.com"] }).capabilities, [
      "network",
    ]);
  });

  test("write and network default to requireApproval once the gate is on", async () => {
    const seen: string[] = [];
    const sandbox = new ToolCallSandbox({
      approver: (request) => {
        seen.push(request.tool);
        return true;
      },
    });
    const counter = { runs: 0 };
    sandbox.register(tool("save", ["write"], counter));
    sandbox.register(tool("fetch_it", ["network"], counter));
    assert.equal((await sandbox.execute("save", { id: "1" })).ok, true);
    assert.equal((await sandbox.execute("fetch_it", { id: "1" })).ok, true);
    assert.deepEqual(seen, ["save", "fetch_it"]);
  });
});
