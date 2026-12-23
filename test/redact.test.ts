import assert from "node:assert/strict";
import { describe, test } from "node:test";
import {
  ToolCallSandbox,
  ToolError,
  redactSecrets,
  type Schema,
  type ToolDefinition,
} from "../src/index.js";

// Fake credential shapes, assembled at runtime so secret scanners
// do not mistake the fixtures for real leaked keys.
const SK_KEY = ["sk", "ant", "api03", "Xk9mQ2vLp7Rt4Zw8Nb3Hs6Yd"].join("-");
const BEARER = ["Bearer", "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"].join(" ");
const AWS_KEY = ["AKIA", "IOSFODNN7EXAMPLE"].join("");
const GH_TOKEN = ["ghp", "aB3dF6hJkL9mNpQrStUvWxYz0123456789"].join("_");
const STRIPE_KEY = ["sk", "live", "4eC39HqLyjWDarjtT1zdp7dc"].join("_");
const PEM_BLOCK = [
  ["-----BEGIN RSA", "PRIVATE KEY-----"].join(" "),
  "MIIBOgIBAAJBAKfakefakefakefakefakefakefakefake",
  ["-----END RSA", "PRIVATE KEY-----"].join(" "),
].join("\n");
const OPAQUE = "aB3dF6hJkL9mNpQrStUvWxYz0123456789+/AbCdEf";

const schema: Schema = {
  type: "object",
  required: ["id"],
  additionalProperties: false,
  properties: { id: { type: "string" } },
};

function echoTool(name: string, output: string, extra?: Partial<ToolDefinition>): ToolDefinition {
  return {
    name,
    description: `${name} test tool`,
    inputSchema: schema,
    capabilities: ["read"],
    handler: () => output,
    ...extra,
  };
}

describe("redactSecrets shapes", () => {
  test("each known credential shape is redacted with its category", () => {
    const cases: Array<[string, string]> = [
      [`key is ${SK_KEY} ok`, "[REDACTED:api-key]"],
      [`auth: ${BEARER}`, "Bearer [REDACTED:bearer-token]"],
      [`aws ${AWS_KEY} here`, "[REDACTED:aws-access-key]"],
      [`gh ${GH_TOKEN} here`, "[REDACTED:github-token]"],
      [`stripe ${STRIPE_KEY} here`, "[REDACTED:api-key]"],
      [`${PEM_BLOCK}\nafter`, "[REDACTED:private-key]"],
    ];
    for (const [input, placeholder] of cases) {
      const { text, summary } = redactSecrets(input);
      assert.ok(text.includes(placeholder), `expected ${placeholder} in: ${text}`);
      assert.equal(summary.total, 1, input);
    }
    assert.ok(!redactSecrets(`k ${SK_KEY}`).text.includes("Xk9mQ2"));
    assert.ok(redactSecrets(`${PEM_BLOCK}\nafter`).text.endsWith("\nafter"));
  });

  test("an unterminated private-key block is redacted to end of text", () => {
    const input = `before\n${PEM_BLOCK.split("\n").slice(0, 2).join("\n")}`;
    const { text, summary } = redactSecrets(input);
    assert.equal(text, "before\n[REDACTED:private-key]");
    assert.equal(summary.byCategory["private-key"], 1);
  });

  test("secret-named assignments keep the field, lose the value, count once", () => {
    const plain = redactSecrets("api_key=plainvalue123456 done");
    assert.equal(plain.text, "api_key=[REDACTED:api-key] done");
    assert.equal(plain.summary.total, 1);

    const json = redactSecrets('{"access_token": "plainvalue123456"}');
    assert.ok(json.text.includes('"access_token": "[REDACTED:api-key]"'));
    assert.equal(json.summary.total, 1);

    // A shaped key under a secret field name is one redaction, not two.
    const shaped = redactSecrets(`api_key=${SK_KEY}`);
    assert.equal(shaped.text, "api_key=[REDACTED:api-key]");
    assert.equal(shaped.summary.total, 1);
  });

  test("high-entropy opaque tokens are redacted", () => {
    const { text, summary } = redactSecrets(`token ${OPAQUE} end`);
    assert.equal(text, "token [REDACTED:high-entropy] end");
    assert.equal(summary.byCategory["high-entropy"], 1);
  });

  test("ordinary identifiers are not touched", () => {
    const untouched = [
      "id 550e8400-e29b-41d4-a716-446655440000 done", // UUID
      "sha256 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 ok", // hex digest
      "commit 9d914e3a2b4c5d6e7f8091a2b3c4d5e6f7a8b9c0 landed", // git SHA
      "order ord_20261223_0042 shipped", // slug id
      "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", // long but zero entropy
      "the quick brown fox jumps over the lazy dog again", // prose
    ];
    for (const input of untouched) {
      const { text, summary } = redactSecrets(input);
      assert.equal(text, input);
      assert.equal(summary.total, 0);
    }
  });

  test("counts recompute: total equals the sum of category counts", () => {
    const { summary } = redactSecrets(
      `${SK_KEY} ${STRIPE_KEY} ${BEARER} ${AWS_KEY} ${OPAQUE}`,
    );
    const sum = Object.values(summary.byCategory).reduce((a, b) => a + (b ?? 0), 0);
    assert.equal(summary.total, sum);
    assert.equal(summary.total, 5);
    assert.equal(summary.byCategory["api-key"], 2);
    assert.equal(summary.mode, "strict");
  });
});

describe("sandbox redaction surfaces", () => {
  test("tool output is scrubbed before it reaches the caller; audit counts it", async () => {
    const sandbox = new ToolCallSandbox();
    sandbox.register(echoTool("leaky", `config: api_key=${SK_KEY} region=eu`));
    const result = await sandbox.execute("leaky", { id: "1" });
    assert.equal(result.ok, true);
    assert.ok(result.output?.includes("[REDACTED:api-key]"));
    assert.ok(!result.output?.includes("Xk9mQ2"));
    assert.equal(result.redactions.total, 1);
    assert.equal(result.redactions.mode, "strict");
    const entry = sandbox.auditLog()[0];
    assert.equal(entry?.redactions.total, 1);
    assert.ok(!sandbox.auditNdjson().includes("Xk9mQ2"));
  });

  test("handler error messages are scrubbed", async () => {
    const sandbox = new ToolCallSandbox();
    sandbox.register(
      echoTool("boom", "", {
        handler: () => {
          throw new Error(`upstream rejected ${BEARER}`);
        },
      }),
    );
    const result = await sandbox.execute("boom", { id: "1" });
    assert.equal(result.decision, "error");
    assert.ok(result.errorMessage?.includes("Bearer [REDACTED:bearer-token]"));
    assert.equal(result.redactions.byCategory["bearer-token"], 1);
  });

  test("validation issue messages are scrubbed", async () => {
    const sandbox = new ToolCallSandbox();
    sandbox.register(
      echoTool("pick", "ok", {
        inputSchema: {
          type: "object",
          required: ["mode"],
          properties: { mode: { type: "string", enum: [SK_KEY] } },
        },
      }),
    );
    const result = await sandbox.execute("pick", { mode: "other" });
    assert.equal(result.errorCode, "INVALID_ARGUMENTS");
    assert.ok(!JSON.stringify(result.validationIssues).includes("Xk9mQ2"));
    assert.equal(result.redactions.total, 1);
  });

  test("approver reason is scrubbed in both result and audit entry", async () => {
    const sandbox = new ToolCallSandbox({
      approver: () => ({
        approved: true,
        approver: "ops-lead",
        reason: `verified against ${SK_KEY}`,
      }),
    });
    sandbox.register(echoTool("wipe", "done", { capabilities: ["destructive"] }));
    const result = await sandbox.execute("wipe", { id: "1" });
    assert.equal(result.ok, true);
    assert.ok(result.approval?.reason?.includes("[REDACTED:api-key]"));
    assert.ok(!sandbox.auditNdjson().includes("Xk9mQ2"));
    assert.equal(sandbox.auditLog()[0]?.redactions.total, 1);
  });

  test("redaction runs before truncation, so no secret prefix survives", async () => {
    const sandbox = new ToolCallSandbox();
    sandbox.register(echoTool("leaky", `${SK_KEY} ${"x".repeat(200)}`));
    const result = await sandbox.execute("leaky", { id: "1" }, { maxOutputBytes: 24 });
    assert.equal(result.truncated, true);
    assert.ok(!result.output?.includes("Xk9mQ2"));
    assert.ok(!result.output?.includes("sk-ant"));
    assert.equal(result.redactions.total, 1);
  });

  test("per-tool off is explicit, passes output through, and is written to audit", async () => {
    const sandbox = new ToolCallSandbox();
    sandbox.register(echoTool("raw", `key ${SK_KEY}`, { redaction: "off" }));
    const result = await sandbox.execute("raw", { id: "1" });
    assert.ok(result.output?.includes(SK_KEY));
    assert.deepEqual(result.redactions, { mode: "off", total: 0, byCategory: {} });
    assert.deepEqual(sandbox.auditLog()[0]?.redactions, {
      mode: "off",
      total: 0,
      byCategory: {},
    });
    assert.equal(sandbox.listTools()[0]?.redaction, "off");
  });

  test("sandbox-level off is the default; a tool can tighten back to strict", async () => {
    const sandbox = new ToolCallSandbox({ redaction: "off" });
    sandbox.register(echoTool("raw", `key ${SK_KEY}`));
    sandbox.register(echoTool("safe", `key ${SK_KEY}`, { redaction: "strict" }));
    const raw = await sandbox.execute("raw", { id: "1" });
    const safe = await sandbox.execute("safe", { id: "1" });
    assert.ok(raw.output?.includes(SK_KEY));
    assert.ok(!safe.output?.includes("Xk9mQ2"));
    assert.equal(safe.redactions.mode, "strict");
  });

  test("invalid redaction modes are rejected at construction and registration", () => {
    assert.throws(
      () => new ToolCallSandbox({ redaction: "loose" as never }),
      (err: unknown) => err instanceof ToolError && err.code === "INVALID_OPTION",
    );
    const sandbox = new ToolCallSandbox();
    assert.throws(
      () => sandbox.register(echoTool("bad", "", { redaction: "loose" as never })),
      (err: unknown) => err instanceof ToolError && err.code === "INVALID_TOOL",
    );
  });

  test("audit redaction summaries are defensive copies", async () => {
    const sandbox = new ToolCallSandbox();
    sandbox.register(echoTool("leaky", `key ${SK_KEY}`));
    await sandbox.execute("leaky", { id: "1" });
    const entry = sandbox.auditLog()[0];
    assert.ok(entry);
    entry.redactions.total = 99;
    entry.redactions.byCategory["api-key"] = 99;
    assert.equal(sandbox.auditLog()[0]?.redactions.total, 1);
    assert.equal(sandbox.auditLog()[0]?.redactions.byCategory["api-key"], 1);
  });
});
