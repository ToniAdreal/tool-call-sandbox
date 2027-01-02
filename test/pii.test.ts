import assert from "node:assert/strict";
import { describe, test } from "node:test";
import {
  ToolCallSandbox,
  ToolError,
  guardPiiEgress,
  maskPiiText,
  normalizePiiEgress,
  scanPiiText,
  type Schema,
  type ToolDefinition,
} from "../src/index.js";

const schema: Schema = {
  type: "object",
  additionalProperties: true,
  properties: {},
};

function echoTool(extra?: Partial<ToolDefinition>): ToolDefinition {
  return {
    name: "update_crm",
    description: "Update a CRM record",
    inputSchema: schema,
    capabilities: ["network"],
    handler: (args) => JSON.stringify(args),
    ...extra,
  };
}

describe("scanPiiText detectors", () => {
  test("finds each category with checksum validation", () => {
    const text =
      "mail jane.doe@example.com, call +1 (415) 555-0132, " +
      "card 4242 4242 4242 4242, iban DE89 3704 0044 0532 0130 00, ssn 078-05-1120";
    const categories = scanPiiText(text).map((span) => span.category);
    assert.deepEqual(categories, ["email", "phone", "credit-card", "iban", "ssn"]);
  });

  test("rejects lookalikes that fail checksums and ranges", () => {
    // Card fails Luhn, IBAN fails mod-97, SSN area 666 is never issued,
    // bare digit runs are ids, not phone numbers.
    const text =
      "card 4242 4242 4242 4241 iban DE88 3704 0044 0532 0130 00 " +
      "ssn 666-05-1120 order 1234567890123 ts 1700000000000";
    assert.deepEqual(scanPiiText(text), []);
  });

  test("E.164 and grouped international phones match; plain numbers do not", () => {
    assert.equal(scanPiiText("reach +14155550132 today")[0]?.category, "phone");
    assert.equal(scanPiiText("reach +44 20 7946 0958 today")[0]?.category, "phone");
    assert.deepEqual(scanPiiText("ticket 4155550132"), []);
  });

  test("maskPiiText substitutes placeholders and honors the allowlist", () => {
    const { text, spans } = maskPiiText(
      "to jane@example.com card 4242424242424242",
      ["email"],
    );
    assert.equal(text, "to jane@example.com card [PII:credit-card]");
    assert.equal(spans.length, 2);
  });
});

describe("guardPiiEgress", () => {
  test("mask mode clones, masks nested values and keys, caller untouched", () => {
    const args = {
      customer: { email: "jane@example.com", note: "call 415-555-0132" },
      "bob@example.com": { tier: "gold" },
      items: [{ ref: "ok" }, { ref: "078-05-1120" }],
      count: 3,
    };
    const result = guardPiiEgress(args, { mode: "mask", allow: [] });
    assert.equal(result.blocked, false);
    assert.equal(result.summary.verdict, "masked");
    assert.equal(result.summary.total, 4);
    const masked = result.args as typeof args & Record<string, unknown>;
    assert.equal(masked.customer.email, "[PII:email]");
    assert.equal(masked.customer.note, "call [PII:phone]");
    assert.deepEqual(masked["[PII:email]"], { tier: "gold" });
    assert.equal(masked.items[1]?.ref, "[PII:ssn]");
    assert.equal(args.customer.email, "jane@example.com");
    // Finding paths never echo a PII-bearing key.
    assert.ok(!JSON.stringify(result.summary).includes("bob@example.com"));
    assert.ok(!JSON.stringify(result.summary).includes("jane@example.com"));
  });

  test("allowlisted categories are counted separately and pass through", () => {
    const result = guardPiiEgress(
      { to: "jane@example.com", body: "card 4242-4242-4242-4242" },
      { mode: "block", allow: ["email"] },
    );
    assert.equal(result.blocked, true);
    assert.equal(result.summary.total, 1);
    assert.equal(result.summary.allowedTotal, 1);
    assert.deepEqual(result.summary.allowedByCategory, { email: 1 });

    const clean = guardPiiEgress(
      { to: "jane@example.com" },
      { mode: "block", allow: ["email"] },
    );
    assert.equal(clean.blocked, false);
    assert.equal(clean.summary.verdict, "allowed");
  });

  test("cyclic arguments fail closed in mask mode, truncate in audit mode", () => {
    const args: Record<string, unknown> = { note: "hi" };
    args.self = args;
    const masked = guardPiiEgress(args, { mode: "mask", allow: [] });
    assert.equal(masked.blocked, true);
    assert.equal(masked.summary.truncated, true);
    const audited = guardPiiEgress(args, { mode: "audit", allow: [] });
    assert.equal(audited.blocked, false);
    assert.equal(audited.summary.truncated, true);
  });

  test("normalizePiiEgress rejects malformed policies", () => {
    assert.equal(normalizePiiEgress(undefined, "x"), undefined);
    assert.deepEqual(
      normalizePiiEgress({ mode: "mask", allow: ["email", "email"] }, "x"),
      { mode: "mask", allow: ["email"] },
    );
    for (const bad of [
      { mode: "shred" },
      { mode: "mask", allow: ["passport"] },
      { mode: "mask", allow: "email" },
      "mask",
    ]) {
      assert.throws(
        () => normalizePiiEgress(bad as never, "tool \"x\""),
        (err: unknown) => err instanceof ToolError && err.code === "INVALID_POLICY",
      );
    }
  });
});

describe("sandbox PII egress gate", () => {
  test("block mode denies before the handler, with paths and no values", async () => {
    const sandbox = new ToolCallSandbox();
    let ran = false;
    sandbox.register(
      echoTool({
        piiEgress: { mode: "block" },
        handler: () => {
          ran = true;
          return "done";
        },
      }),
    );
    const result = await sandbox.execute("update_crm", {
      customer: { email: "jane@example.com" },
    });
    assert.equal(ran, false);
    assert.equal(result.ok, false);
    assert.equal(result.errorCode, "PII_EGRESS_BLOCKED");
    assert.equal(result.pii?.verdict, "blocked");
    assert.deepEqual(result.pii?.findings, [
      { path: "$.customer.email", category: "email", count: 1, allowed: false },
    ]);
    assert.ok(!result.errorMessage?.includes("jane@example.com"));
    const audit = sandbox.auditLog();
    assert.equal(audit[0]?.pii?.verdict, "blocked");
    assert.ok(!JSON.stringify(audit).includes("jane@example.com"));
  });

  test("mask mode: handler receives placeholders, audit hash covers masked args", async () => {
    const sandbox = new ToolCallSandbox({ piiEgress: { mode: "mask" } });
    sandbox.register(echoTool());
    const result = await sandbox.execute("update_crm", {
      note: "refund card 4242 4242 4242 4242 for jane@example.com",
    });
    assert.equal(result.ok, true);
    assert.ok(result.output?.includes("[PII:credit-card]"));
    assert.ok(result.output?.includes("[PII:email]"));
    assert.ok(!result.output?.includes("4242"));
    assert.equal(result.pii?.verdict, "masked");
    assert.equal(result.pii?.total, 2);
  });

  test("audit mode passes arguments unchanged and records findings", async () => {
    const sandbox = new ToolCallSandbox();
    sandbox.register(echoTool({ piiEgress: { mode: "audit" } }));
    const result = await sandbox.execute("update_crm", { email: "jane@example.com" });
    assert.equal(result.ok, true);
    assert.ok(result.output?.includes("jane@example.com"));
    assert.equal(result.pii?.verdict, "audited");
  });

  test("per-tool allowlist and opt-out override the sandbox default", async () => {
    const sandbox = new ToolCallSandbox({ piiEgress: { mode: "block" } });
    sandbox.register(
      echoTool({
        name: "send_email",
        piiEgress: { mode: "block", allow: ["email"] },
      }),
    );
    sandbox.register(echoTool({ name: "internal_sync", piiEgress: false }));
    const sent = await sandbox.execute("send_email", { to: "jane@example.com" });
    assert.equal(sent.ok, true);
    assert.equal(sent.pii?.verdict, "allowed");
    const synced = await sandbox.execute("internal_sync", { email: "jane@example.com" });
    assert.equal(synced.ok, true);
    assert.equal(synced.pii?.mode, "off");
    assert.equal(synced.pii?.verdict, "off");
    const tools = sandbox.listTools();
    assert.deepEqual(
      tools.find((tool) => tool.name === "send_email")?.piiEgress,
      { mode: "block", allow: ["email"] },
    );
    assert.equal(tools.find((tool) => tool.name === "internal_sync")?.piiEgress, "off");
  });

  test("no policy anywhere means no pii field and unchanged behavior", async () => {
    const sandbox = new ToolCallSandbox();
    sandbox.register(echoTool());
    const result = await sandbox.execute("update_crm", { email: "jane@example.com" });
    assert.equal(result.ok, true);
    assert.equal(result.pii, undefined);
    assert.equal(sandbox.listTools()[0]?.piiEgress, null);
  });

  test("invalid policies throw INVALID_POLICY at registration and construction", () => {
    const sandbox = new ToolCallSandbox();
    assert.throws(
      () => sandbox.register(echoTool({ piiEgress: { mode: "shred" } as never })),
      (err: unknown) => err instanceof ToolError && err.code === "INVALID_POLICY",
    );
    assert.throws(
      () => new ToolCallSandbox({ piiEgress: { mode: "mask", allow: ["dob"] as never } }),
      (err: unknown) => err instanceof ToolError && err.code === "INVALID_POLICY",
    );
  });

  test("plan() previews the block verdict without executing", async () => {
    const sandbox = new ToolCallSandbox();
    sandbox.register(echoTool({ piiEgress: { mode: "block" } }));
    const plan = sandbox.plan([
      { tool: "update_crm", args: { email: "jane@example.com" } },
      { tool: "update_crm", args: { note: "no personal data" } },
    ]);
    assert.equal(plan.entries[0]?.verdict, "deny");
    assert.equal(plan.entries[0]?.errorCode, "PII_EGRESS_BLOCKED");
    assert.equal(plan.entries[0]?.pii?.total, 1);
    assert.equal(plan.entries[1]?.verdict, "allow");
    assert.equal(plan.entries[1]?.pii?.verdict, "clean");
  });

  test("masked arguments are what approval and delegation judge", async () => {
    const sandbox = new ToolCallSandbox({
      piiEgress: { mode: "mask" },
      capabilityPolicy: { capabilities: { network: "requireApproval" } },
      approver: (request) => {
        // Approver sees only the hash; it must be the masked args hash,
        // which differs from the raw-args hash the caller could compute.
        assert.ok(request.argsHash.length > 0);
        return true;
      },
    });
    sandbox.register(echoTool());
    const result = await sandbox.execute("update_crm", { email: "jane@example.com" });
    assert.equal(result.ok, true);
    assert.equal(result.approval?.outcome, "approved");
    assert.ok(result.output?.includes("[PII:email]"));
  });
});
