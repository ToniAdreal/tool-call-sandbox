import assert from "node:assert/strict";
import { describe, test } from "node:test";
import {
  ToolCallSandbox,
  ToolError,
  type SandboxOptions,
  type ToolDefinition,
} from "../src/index.js";

const T0 = Date.UTC(2027, 0, 1, 12, 0, 0);

function makeSandbox(options: SandboxOptions = {}, startMs = T0) {
  let nowMs = startMs;
  const sandbox = new ToolCallSandbox({ now: () => nowMs, ...options });
  const calls: Array<{ tool: string; principal?: string; delegationId?: string }> = [];
  const register = (extra: Partial<ToolDefinition> & { name: string }) =>
    sandbox.register({
      description: `${extra.name} test tool`,
      capabilities: ["read"],
      inputSchema: {
        type: "object",
        required: ["q"],
        additionalProperties: false,
        properties: {
          q: { type: "string" },
          limit: { type: "integer", minimum: 0 },
          region: { type: "string" },
        },
      },
      handler: (_args, ctx) => {
        calls.push({
          tool: extra.name,
          ...(ctx.principal !== undefined ? { principal: ctx.principal } : {}),
          ...(ctx.delegationId !== undefined ? { delegationId: ctx.delegationId } : {}),
        });
        return `${extra.name} ok`;
      },
      ...extra,
    });
  register({ name: "search", costUnits: 2 });
  register({ name: "fetch" });
  register({ name: "delete_record", capabilities: ["destructive"] });
  return {
    sandbox,
    calls,
    setNow: (ms: number) => {
      nowMs = ms;
    },
    now: () => nowMs,
  };
}

function root(sandbox: ToolCallSandbox, extra: Record<string, unknown> = {}) {
  return sandbox.createDelegationRoot({
    principal: "parent-agent",
    tools: ["search", "fetch", "delete_record"],
    budget: { maxCalls: 10, maxCostUnits: 20 },
    ttlMs: 60_000,
    maxDepth: 3,
    ...extra,
  } as never);
}

function child(sandbox: ToolCallSandbox, parentId: string, extra: Record<string, unknown> = {}) {
  return sandbox.delegate(parentId, {
    principal: "research-subagent",
    tools: ["search"],
    budget: { maxCalls: 5, maxCostUnits: 10 },
    ...extra,
  } as never);
}

function throwsCode(fn: () => unknown, code: string) {
  assert.throws(fn, (err: unknown) => err instanceof ToolError && err.code === code);
}

describe("subagent delegation issuance", () => {
  test("root and child snapshots carry narrowed authority and remaining share", () => {
    const { sandbox } = makeSandbox();
    const r = root(sandbox);
    assert.equal(r.id, "dlg-1");
    assert.equal(r.depth, 0);
    assert.equal(r.status, "active");
    assert.equal(r.remainingCalls, 10);
    const c = child(sandbox, r.id);
    assert.equal(c.id, "dlg-2");
    assert.equal(c.parentId, r.id);
    assert.equal(c.depth, 1);
    assert.deepEqual(c.tools, ["search"]);
    assert.equal(c.expiresAt, r.expiresAt); // omitted expiry inherits
    assert.equal(sandbox.listDelegations().length, 2);
    // Snapshots are defensive copies.
    c.tools.push("delete_record");
    assert.deepEqual(sandbox.delegationSnapshot(c.id)?.tools, ["search"]);
  });

  test("widening tools, expiry, or depth is refused by name", () => {
    const { sandbox, now } = makeSandbox();
    const r = root(sandbox, { maxDepth: 1 });
    throwsCode(() => child(sandbox, r.id, { tools: ["search", "shell"] }), "DELEGATION_SCOPE_EXCEEDED");
    throwsCode(
      () => child(sandbox, r.id, { expiresAt: now() + 61_000 }),
      "DELEGATION_SCOPE_EXCEEDED",
    );
    const c = child(sandbox, r.id, { expiresAt: now() + 60_000 }); // exactly parent expiry: allowed
    assert.equal(c.depth, 1); // exactly maxDepth: allowed
    throwsCode(
      () =>
        sandbox.delegate(c.id, {
          principal: "grandchild",
          tools: ["search"],
          budget: { maxCalls: 1, maxCostUnits: 2 },
        }),
      "DELEGATION_DEPTH_EXCEEDED",
    );
    const flat = root(sandbox, { maxDepth: 0 });
    throwsCode(() => child(sandbox, flat.id), "DELEGATION_DEPTH_EXCEEDED");
  });

  test("budget share may not exceed the parent's remaining budget", async () => {
    const { sandbox } = makeSandbox();
    const r = root(sandbox);
    throwsCode(
      () => child(sandbox, r.id, { budget: { maxCalls: 11, maxCostUnits: 10 } }),
      "DELEGATION_BUDGET_EXCEEDED",
    );
    // Omitting a dimension the parent caps is also refused.
    throwsCode(() => child(sandbox, r.id, { budget: { maxCalls: 5 } }), "DELEGATION_BUDGET_EXCEEDED");
    const c = child(sandbox, r.id, { budget: { maxCalls: 10, maxCostUnits: 20 } }); // exactly remaining
    await sandbox.execute("search", { q: "x" }, { delegationId: c.id });
    // Parent remaining dropped by the chain charge, so a fresh
    // full-size share no longer fits.
    throwsCode(
      () => child(sandbox, r.id, { budget: { maxCalls: 10, maxCostUnits: 20 } }),
      "DELEGATION_BUDGET_EXCEEDED",
    );
  });

  test("argument constraints may only narrow, never drop or loosen", () => {
    const { sandbox } = makeSandbox();
    const r = root(sandbox, {
      argConstraints: {
        search: {
          limit: { kind: "max", value: 10 },
          region: { kind: "oneOf", values: ["us", "eu"] },
          q: { kind: "prefix", value: "docs:" },
        },
      },
    });
    const narrowed = {
      search: {
        limit: { kind: "max", value: 5 },
        region: { kind: "oneOf", values: ["us"] },
        q: { kind: "prefix", value: "docs:api" },
      },
    };
    assert.equal(child(sandbox, r.id, { argConstraints: narrowed }).depth, 1);
    // Dropped constraint.
    throwsCode(() => child(sandbox, r.id), "DELEGATION_SCOPE_EXCEEDED");
    // Loosened max.
    throwsCode(
      () =>
        child(sandbox, r.id, {
          argConstraints: { search: { ...narrowed.search, limit: { kind: "max", value: 11 } } },
        }),
      "DELEGATION_SCOPE_EXCEEDED",
    );
    // equals inside the parent range/set/prefix narrows fine.
    assert.ok(
      child(sandbox, r.id, {
        argConstraints: {
          search: {
            limit: { kind: "equals", value: 10 },
            region: { kind: "equals", value: "eu" },
            q: { kind: "equals", value: "docs:readme" },
          },
        },
      }),
    );
    // A max under a parent equals is not provably narrower.
    const eq = root(sandbox, {
      argConstraints: { search: { limit: { kind: "equals", value: 3 } } },
    });
    throwsCode(
      () =>
        child(sandbox, eq.id, {
          argConstraints: { search: { limit: { kind: "max", value: 3 } } },
        }),
      "DELEGATION_SCOPE_EXCEEDED",
    );
  });

  test("malformed specs fail closed with INVALID_DELEGATION", () => {
    const { sandbox } = makeSandbox();
    const base = {
      principal: "p",
      tools: ["search"],
      budget: { maxCalls: 1 },
      ttlMs: 1000,
    };
    throwsCode(() => sandbox.createDelegationRoot({ ...base, ttlMs: undefined } as never), "INVALID_DELEGATION");
    throwsCode(
      () => sandbox.createDelegationRoot({ ...base, expiresAt: T0 + 1000 } as never),
      "INVALID_DELEGATION",
    );
    throwsCode(() => sandbox.createDelegationRoot({ ...base, tools: [] } as never), "INVALID_DELEGATION");
    throwsCode(
      () => sandbox.createDelegationRoot({ ...base, tools: ["search", "search"] } as never),
      "INVALID_DELEGATION",
    );
    throwsCode(() => sandbox.createDelegationRoot({ ...base, budget: {} } as never), "INVALID_DELEGATION");
    throwsCode(
      () => sandbox.createDelegationRoot({ ...base, surprise: true } as never),
      "INVALID_DELEGATION",
    );
    throwsCode(
      () =>
        sandbox.createDelegationRoot({
          ...base,
          argConstraints: { fetch: { q: { kind: "prefix", value: "x" } } },
        } as never),
      "INVALID_DELEGATION",
    );
    const r = root(sandbox);
    throwsCode(() => child(sandbox, r.id, { maxDepth: 9 }), "INVALID_DELEGATION");
    throwsCode(() => sandbox.delegate("dlg-999", { principal: "x", tools: ["search"], budget: { maxCalls: 1, maxCostUnits: 1 } }), "DELEGATION_NOT_FOUND");
  });
});

describe("delegated execution", () => {
  test("in-scope call runs, chain-charges, and attributes the child principal", async () => {
    const { sandbox, calls } = makeSandbox();
    const r = root(sandbox);
    const c = child(sandbox, r.id);
    const result = await sandbox.execute("search", { q: "docs" }, { delegationId: c.id });
    assert.equal(result.ok, true);
    assert.deepEqual(calls, [{ tool: "search", principal: "research-subagent", delegationId: c.id }]);
    assert.equal(result.delegation?.charged, true);
    assert.deepEqual(
      result.delegation?.chain.map((l) => [l.grantId, l.principal, l.depth]),
      [
        [r.id, "parent-agent", 0],
        [c.id, "research-subagent", 1],
      ],
    );
    assert.equal(result.delegation?.remainingCalls, 4);
    assert.equal(result.delegation?.remainingCostUnits, 8); // search costs 2
    assert.equal(sandbox.delegationSnapshot(r.id)?.usedCalls, 1); // chain charge
    assert.equal(sandbox.auditLog()[0]?.delegation?.charged, true);
    // Undelegated calls are unchanged.
    const plain = await sandbox.execute("search", { q: "docs" });
    assert.equal(plain.delegation, undefined);
  });

  test("out-of-scope tool, unknown grant, and principal mismatch deny by name", async () => {
    const { sandbox, calls } = makeSandbox();
    const r = root(sandbox);
    const c = child(sandbox, r.id);
    const scope = await sandbox.execute("fetch", { q: "x" }, { delegationId: c.id });
    assert.equal(scope.errorCode, "DELEGATION_SCOPE_EXCEEDED");
    assert.equal(scope.delegation?.charged, false);
    assert.equal(scope.delegation?.denialCode, "DELEGATION_SCOPE_EXCEEDED");
    const unknown = await sandbox.execute("search", { q: "x" }, { delegationId: "dlg-999" });
    assert.equal(unknown.errorCode, "DELEGATION_NOT_FOUND");
    assert.deepEqual(unknown.delegation?.chain, []);
    const mismatch = await sandbox.execute(
      "search",
      { q: "x" },
      { delegationId: c.id, principal: "someone-else" },
    );
    assert.equal(mismatch.errorCode, "DELEGATION_PRINCIPAL_MISMATCH");
    const matching = await sandbox.execute(
      "search",
      { q: "x" },
      { delegationId: c.id, principal: "research-subagent" },
    );
    assert.equal(matching.ok, true);
    assert.equal(calls.length, 1); // only the matching call ran
    assert.equal(sandbox.delegationSnapshot(c.id)?.usedCalls, 1);
  });

  test("argument constraints judge the call; missing arguments fail closed", async () => {
    const { sandbox, calls } = makeSandbox();
    const r = root(sandbox, {
      argConstraints: {
        search: {
          limit: { kind: "max", value: 10 },
          region: { kind: "oneOf", values: ["us", "eu"] },
          q: { kind: "prefix", value: "docs:" },
        },
      },
    });
    const c = child(sandbox, r.id, {
      argConstraints: {
        search: {
          limit: { kind: "max", value: 5 },
          region: { kind: "equals", value: "us" },
          q: { kind: "prefix", value: "docs:api" },
        },
      },
    });
    const ok = await sandbox.execute(
      "search",
      { q: "docs:api intro", limit: 5, region: "us" },
      { delegationId: c.id },
    );
    assert.equal(ok.ok, true); // exactly at the max is allowed
    for (const args of [
      { q: "docs:api intro", limit: 6, region: "us" },
      { q: "docs:api intro", limit: 5, region: "eu" },
      { q: "docs:other", limit: 5, region: "us" },
      { q: "docs:api intro", region: "us" }, // limit missing: cannot verify
    ]) {
      const denied = await sandbox.execute("search", args, { delegationId: c.id });
      assert.equal(denied.errorCode, "DELEGATION_ARG_CONSTRAINT", JSON.stringify(args));
      assert.equal(denied.delegation?.charged, false);
    }
    assert.equal(calls.length, 1);
  });

  test("budget share: exact cap allowed, next call exhausted, siblings share the parent cap", async () => {
    const { sandbox } = makeSandbox();
    const r = root(sandbox, { budget: { maxCalls: 3, maxCostUnits: 20 } });
    const a = child(sandbox, r.id, { budget: { maxCalls: 3, maxCostUnits: 20 } });
    const b = sandbox.delegate(r.id, {
      principal: "sibling",
      tools: ["search"],
      budget: { maxCalls: 3, maxCostUnits: 20 },
    });
    assert.equal((await sandbox.execute("search", { q: "1" }, { delegationId: a.id })).ok, true);
    assert.equal((await sandbox.execute("search", { q: "2" }, { delegationId: a.id })).ok, true);
    assert.equal((await sandbox.execute("search", { q: "3" }, { delegationId: b.id })).ok, true);
    const denied = await sandbox.execute("search", { q: "4" }, { delegationId: b.id });
    assert.equal(denied.errorCode, "DELEGATION_BUDGET_EXHAUSTED");
    assert.match(denied.errorMessage ?? "", new RegExp(r.id)); // the parent cap governs
    assert.equal(denied.delegation?.charged, false);
  });

  test("cost-unit share charges the tool's declared costUnits", async () => {
    const { sandbox } = makeSandbox();
    const r = root(sandbox);
    const c = child(sandbox, r.id, { budget: { maxCalls: 10, maxCostUnits: 4 } });
    assert.equal((await sandbox.execute("search", { q: "1" }, { delegationId: c.id })).ok, true);
    const second = await sandbox.execute("search", { q: "2" }, { delegationId: c.id });
    assert.equal(second.ok, true);
    assert.equal(second.delegation?.remainingCostUnits, 0);
    const third = await sandbox.execute("search", { q: "3" }, { delegationId: c.id });
    assert.equal(third.errorCode, "DELEGATION_BUDGET_EXHAUSTED");
  });

  test("expiry: a call exactly at the expiry instant is expired", async () => {
    const { sandbox, setNow } = makeSandbox();
    const r = root(sandbox);
    const c = child(sandbox, r.id);
    setNow(T0 + 59_999);
    assert.equal((await sandbox.execute("search", { q: "x" }, { delegationId: c.id })).ok, true);
    setNow(T0 + 60_000);
    const denied = await sandbox.execute("search", { q: "x" }, { delegationId: c.id });
    assert.equal(denied.errorCode, "DELEGATION_EXPIRED");
    assert.equal(sandbox.delegationSnapshot(c.id)?.status, "expired");
    throwsCode(() => child(sandbox, r.id), "DELEGATION_EXPIRED");
  });

  test("revocation cascades to descendants and blocks further delegation", async () => {
    const { sandbox, calls } = makeSandbox();
    const r = root(sandbox);
    const a = child(sandbox, r.id);
    const b = sandbox.delegate(a.id, {
      principal: "grandchild",
      tools: ["search"],
      budget: { maxCalls: 2, maxCostUnits: 4 },
    });
    sandbox.revokeDelegation(a.id, "task cancelled");
    const denied = await sandbox.execute("search", { q: "x" }, { delegationId: b.id });
    assert.equal(denied.errorCode, "DELEGATION_REVOKED");
    assert.match(denied.errorMessage ?? "", new RegExp(a.id));
    assert.equal(calls.length, 0);
    const snap = sandbox.delegationSnapshot(b.id);
    assert.equal(snap?.status, "revoked");
    assert.equal(snap?.revokedByAncestorId, a.id);
    throwsCode(
      () =>
        sandbox.delegate(b.id, {
          principal: "great-grandchild",
          tools: ["search"],
          budget: { maxCalls: 1, maxCostUnits: 2 },
        }),
      "DELEGATION_REVOKED",
    );
    // Idempotent, first record stands; unknown ids throw.
    assert.equal(sandbox.revokeDelegation(a.id, "again").revokeReason, "task cancelled");
    throwsCode(() => sandbox.revokeDelegation("dlg-999"), "DELEGATION_NOT_FOUND");
    // The root itself is untouched.
    assert.equal(sandbox.delegationSnapshot(r.id)?.status, "active");
  });

  test("concurrent calls cannot both spend the last unit of a share", async () => {
    const { sandbox } = makeSandbox();
    let release: () => void = () => undefined;
    sandbox.register({
      name: "slow_search",
      description: "blocks until released",
      capabilities: ["read"],
      inputSchema: { type: "object", required: ["q"], properties: { q: { type: "string" } } },
      handler: () => new Promise<string>((resolve) => (release = () => resolve("done"))),
    });
    const r = sandbox.createDelegationRoot({
      principal: "parent-agent",
      tools: ["slow_search"],
      budget: { maxCalls: 1 },
      ttlMs: 60_000,
    });
    const first = sandbox.execute("slow_search", { q: "1" }, { delegationId: r.id });
    await new Promise((resolve) => setImmediate(resolve));
    const second = await sandbox.execute("slow_search", { q: "2" }, { delegationId: r.id });
    assert.equal(second.errorCode, "DELEGATION_BUDGET_EXHAUSTED");
    release();
    assert.equal((await first).ok, true);
    assert.equal(sandbox.delegationSnapshot(r.id)?.usedCalls, 1);
  });
});

describe("delegation composition with other gates", () => {
  test("out-of-scope calls never reach the approver; approval denial charges no share", async () => {
    let asks = 0;
    let approve = false;
    const { sandbox, calls } = makeSandbox({
      capabilityPolicy: {
        quorum: { tools: { delete_record: { required: 1, approvers: ["alice"] } } },
      },
      approver: () => {
        asks += 1;
        return approve;
      },
    });
    const r = root(sandbox);
    const c = child(sandbox, r.id); // search only
    const scope = await sandbox.execute("delete_record", { q: "x" }, { delegationId: c.id });
    assert.equal(scope.errorCode, "DELEGATION_SCOPE_EXCEEDED");
    assert.equal(asks, 0);

    const d = sandbox.delegate(r.id, {
      principal: "deleter",
      tools: ["delete_record"],
      budget: { maxCalls: 2, maxCostUnits: 4 },
    });
    const vetoed = await sandbox.execute("delete_record", { q: "x" }, { delegationId: d.id });
    assert.equal(vetoed.errorCode, "APPROVAL_VETOED");
    assert.equal(vetoed.delegation?.charged, false);
    assert.equal(sandbox.delegationSnapshot(d.id)?.usedCalls, 0);
    approve = true;
    const allowed = await sandbox.execute("delete_record", { q: "x" }, { delegationId: d.id });
    assert.equal(allowed.ok, true);
    assert.equal(allowed.delegation?.charged, true);
    assert.equal(calls.length, 1);
  });

  test("revocation during the approval wait blocks admission", async () => {
    const { sandbox, calls } = makeSandbox({
      approver: () => {
        sandboxRef.revokeDelegation(grantId, "pulled mid-approval");
        return true;
      },
    });
    const sandboxRef = sandbox;
    const r = root(sandbox);
    const d = sandbox.delegate(r.id, {
      principal: "deleter",
      tools: ["delete_record"],
      budget: { maxCalls: 2, maxCostUnits: 4 },
    });
    const grantId = d.id;
    const result = await sandbox.execute("delete_record", { q: "x" }, { delegationId: d.id });
    assert.equal(result.errorCode, "DELEGATION_REVOKED");
    assert.equal(result.delegation?.charged, false);
    assert.equal(calls.length, 0);
    assert.equal(sandbox.delegationSnapshot(d.id)?.usedCalls, 0);
  });

  test("rate limiting keys on the child principal; denials spend no tokens or share", async () => {
    const { sandbox } = makeSandbox({
      rateLimit: { perPrincipal: { capacity: 1, refillPerSecond: 0.001 } },
    });
    const r = root(sandbox);
    const c = child(sandbox, r.id);
    const scope = await sandbox.execute("fetch", { q: "x" }, { delegationId: c.id });
    assert.equal(scope.errorCode, "DELEGATION_SCOPE_EXCEEDED");
    const first = await sandbox.execute("search", { q: "x" }, { delegationId: c.id });
    assert.equal(first.ok, true); // scope denial spent no token
    assert.equal(first.rateLimit?.principal, "research-subagent");
    const limited = await sandbox.execute("search", { q: "x" }, { delegationId: c.id });
    assert.equal(limited.errorCode, "RATE_LIMITED");
    assert.equal(limited.delegation?.charged, false);
    assert.equal(sandbox.delegationSnapshot(c.id)?.usedCalls, 1);
  });

  test("cost ledger attributes the child; cost denial charges no share", async () => {
    const { sandbox } = makeSandbox({
      costBudget: { perPrincipal: { maxMicroUnitsPerDay: 250 } },
    });
    sandbox.register({
      name: "summarize",
      description: "priced tool",
      capabilities: ["read"],
      price: { perCallMicroUnits: 250 },
      inputSchema: { type: "object", required: ["q"], properties: { q: { type: "string" } } },
      handler: () => "summary",
    });
    const r = sandbox.createDelegationRoot({
      principal: "parent-agent",
      tools: ["summarize", "fetch"],
      budget: { maxCalls: 10 },
      ttlMs: 60_000,
    });
    const c = sandbox.delegate(r.id, {
      principal: "research-subagent",
      tools: ["summarize"],
      budget: { maxCalls: 5 },
    });
    const scope = await sandbox.execute("fetch", { q: "x" }, { delegationId: c.id });
    assert.equal(scope.errorCode, "DELEGATION_SCOPE_EXCEEDED");
    assert.equal(sandbox.costLedger().length, 0);
    const first = await sandbox.execute("summarize", { q: "x" }, { delegationId: c.id });
    assert.equal(first.ok, true);
    assert.equal(sandbox.costLedger()[0]?.principal, "research-subagent");
    const denied = await sandbox.execute("summarize", { q: "x" }, { delegationId: c.id });
    assert.equal(denied.errorCode, "COST_BUDGET_EXHAUSTED");
    assert.equal(denied.delegation?.charged, false);
    assert.equal(sandbox.delegationSnapshot(c.id)?.usedCalls, 1);
  });

  test("retry attempts each charge the share; delegation denials are not retried", async () => {
    const { sandbox } = makeSandbox({ sleep: async () => undefined });
    let attempts = 0;
    sandbox.register({
      name: "flaky_search",
      description: "fails once",
      capabilities: ["read"],
      idempotent: true,
      resilience: { retry: { maxAttempts: 3, initialDelayMs: 1, jitter: "none" } },
      inputSchema: { type: "object", required: ["q"], properties: { q: { type: "string" } } },
      handler: () => {
        attempts += 1;
        if (attempts === 1) throw new ToolError("UPSTREAM_DOWN", "down");
        return "ok";
      },
    });
    const r = sandbox.createDelegationRoot({
      principal: "parent-agent",
      tools: ["flaky_search"],
      budget: { maxCalls: 5 },
      ttlMs: 60_000,
    });
    const result = await sandbox.execute("flaky_search", { q: "x" }, { delegationId: r.id });
    assert.equal(result.ok, true);
    assert.equal(sandbox.delegationSnapshot(r.id)?.usedCalls, 2);
    sandbox.revokeDelegation(r.id);
    const denied = await sandbox.execute("flaky_search", { q: "x" }, { delegationId: r.id });
    assert.equal(denied.errorCode, "DELEGATION_REVOKED");
    assert.equal(attempts, 2); // handler never re-ran
  });
});
