# tool-call-sandbox

A zero-dependency TypeScript sandbox for LLM agent tool calls: allowlisted tools, schema-validated arguments, capability policy with human approval gates, session-level tool-call budgets, dry-run planning, saga compensation rollback, secret redaction, per-call timeouts, bounded output, and a complete audit trail of every execution attempt.

Node ≥ 20. No runtime dependencies.

## Why

An LLM agent that can call tools is one prompt injection away from calling the wrong tool with the wrong arguments. The model is not a security boundary; the code that executes its tool calls has to be. This library puts eight gates between a model's tool-call request and your handler:

1. **Allowlist** — only registered tool names can run. A request for `shell` when no shell tool exists is denied before anything executes.
2. **Argument validation** — arguments are checked against a JSON-Schema-style schema (types, required fields, string length, numeric ranges, enums, additional-property rejection) by a hand-written validator.
3. **Capability policy** — tools declare what they can do (`read` / `write` / `network` / `destructive`; undeclared means destructive). Policy maps each class to `allow` / `deny` / `requireApproval`, per-tool entries can only tighten, and a destructive call can be held for a human approver before anything executes. Every non-approval outcome fails closed.
4. **Session budget** — per-session quotas on executed calls, cumulative delivered output bytes, and cost units are checked and reserved before execution. A runaway loop of individually legal calls hits the budget wall and is denied by dimension (`BUDGET_EXHAUSTED`) without its handler running.
5. **Concurrency cap** — simultaneous executions are bounded; excess calls are denied rather than queued into unbounded pending work.
6. **Timeout** — each call gets a deadline. The deadline fires an `AbortSignal` into the handler, and the timeout verdict stands even if the handler ignores the signal.
7. **Secret redaction** — credential shapes and high-entropy tokens are scrubbed from tool output, error messages, and audit free text before they reach the model's context or your logs. Strict by default; opting a tool out is explicit and itself audited.
8. **Output cap** — serialized output is truncated to a byte budget and flagged `truncated`, so a tool cannot flood the model's context (or your logs) with megabytes of text.

Multi-step workflows get `executeSaga()`: steps run sequentially through the same gates, and a failed step compensates the completed steps in reverse order. Every call — allowed, denied, timed out, or errored — produces an audit entry: sequence number, timestamp, tool name, a SHA-256 hash of the canonicalized arguments (never the argument values), the verdict, and the duration.

## Quickstart

```bash
npm install
npm test     # 117 tests
npm run demo
```

```ts
import { ToolCallSandbox, createCalculatorTool, createReadFileTool } from "@toniadreal/tool-call-sandbox";

const sandbox = new ToolCallSandbox({ maxConcurrent: 4, defaultTimeoutMs: 5_000 });
sandbox.register(createCalculatorTool());
sandbox.register(createReadFileTool("/srv/agent-workspace"));

const result = await sandbox.execute("calculator", { expression: "2 + 3 * 4" });
// { ok: true, decision: "allow", output: "14", truncated: false, ... }

const denied = await sandbox.execute("shell", { command: "cat /etc/passwd" });
// { ok: false, decision: "deny", errorCode: "TOOL_NOT_ALLOWED", ... }

console.log(sandbox.auditNdjson());
```

Register your own tools with a schema and a handler:

```ts
sandbox.register({
  name: "lookup_order",
  description: "Look up an order by id.",
  inputSchema: {
    type: "object",
    required: ["orderId"],
    additionalProperties: false,
    properties: {
      orderId: { type: "string", pattern: "^ord_[0-9]+$", maxLength: 32 },
    },
  },
  timeoutMs: 2_000,
  handler: async (args, { signal }) => {
    return orders.get(args.orderId as string, { signal });
  },
});
```

## Session budgets

Per-call gates bound a single execution; they do not bound a loop. An agent stuck retrying a legal tool call passes every per-call gate forever. Session budgets bound the aggregate:

```ts
sandbox.register({
  name: "search",
  description: "Search the corpus.",
  inputSchema: { type: "object", required: ["q"], properties: { q: { type: "string" } } },
  costUnits: 5, // declared cost per execution; defaults to 1, 0 is free
  handler: async (args) => search(args.q as string),
});

sandbox.openSession("run-42", { maxCalls: 50, maxOutputBytes: 65_536, maxCostUnits: 200 });

const result = await sandbox.execute("search", { q: "refund policy" }, { sessionId: "run-42" });
// result.budget: { usedCalls, usedOutputBytes, usedCostUnits, remainingCalls, ... }

sandbox.budgetSnapshot("run-42"); // current usage and remaining quota
sandbox.resetSession("run-42");   // zero the counters, keep the limits
```

Semantics, precisely:

- **Checked before execution, never after.** Calls and cost are known up front: if `used + this call` would exceed `maxCalls` or `maxCostUnits`, the call is denied with `BUDGET_EXHAUSTED` and `budgetDimension` naming the dimension (`calls` / `costUnits` / `outputBytes`). Landing exactly on a limit is allowed.
- **Bytes are a hard cumulative cap on delivered output.** A call's effective output cap is tightened to the session's remaining byte allowance, so a crossing output is truncated at the allowance and cumulative delivered bytes never exceed `maxOutputBytes`. Once the allowance is spent, the next call is denied (`outputBytes`) before executing. In-flight calls reserve their allowance, so concurrent calls cannot spend the same bytes twice; unused reservation is released when a call settles.
- **Reservations are atomic.** Budget is reserved in the same synchronous step as the concurrency slot, before any `await`, so two concurrent calls cannot both pass the same quota.
- **Only executed calls charge.** Allowlist, validation, session, budget, and concurrency denials charge nothing. Executions that error or time out still charge calls and cost (the handler ran) and zero bytes.
- **Sessions are isolated and auditable.** Different `sessionId`s never share counters. Every session audit entry carries its charges and the post-call remaining-quota snapshot, so usage recomputes from the audit log alone. Executing in a session that was never opened denies with `SESSION_NOT_FOUND`. Calls without a `sessionId` are unbudgeted, as before.
- A sandbox-wide default can be set with `new ToolCallSandbox({ sessionBudget })`; `openSession(id)` then applies it.

## Capability policy and human approval

Registration alone should not make a write tool as easy to call as a read tool. Tools declare capabilities, and policy decides what each class needs:

```ts
const sandbox = new ToolCallSandbox({
  capabilityPolicy: {
    capabilities: { read: "allow", network: "requireApproval", destructive: "requireApproval" },
    tools: { export_all: "deny" }, // per-tool entries can only tighten, never loosen
  },
  approver: async (request) => {
    // request: { tool, argsHash, capabilities, sessionId?, requestedAt }
    // Argument values are not included; wire this to your review queue.
    return { approved: true, approver: "ops-lead", reason: "ticket 42" };
  },
  approvalTimeoutMs: 30_000, // default; expiry fails closed
});

sandbox.register({
  name: "delete_record",
  description: "Permanently delete a record.",
  capabilities: ["destructive"],
  inputSchema: { type: "object", required: ["id"], properties: { id: { type: "string" } } },
  handler: async (args) => deleteRecord(args.id as string),
});
```

Semantics, precisely:

- **Undeclared means destructive.** A tool that forgets `capabilities` is treated as `["destructive"]`, never as read-only. Declaring an empty array or an unknown capability is rejected at registration. The bundled tools declare theirs: `read_file` and `calculator` are `read`, `http_get` is `network`.
- **Strictest action wins.** The effective action is the strictest of every capability the tool carries and any per-tool entry (`deny` > `requireApproval` > `allow`). A per-tool `allow` cannot loosen a capability `deny`; a per-tool `requireApproval` tightens a read tool. Capabilities with no policy entry default to `read: allow`, `write` / `network` / `destructive: requireApproval`.
- **The gate is opt-in.** Setting `capabilityPolicy` or `approver` enables enforcement; with neither, calls run exactly as before and capabilities are only reported via `listTools()`.
- **Approval happens before execution, budget, and the concurrency slot.** A refused call charges no session budget and holds no slot while a human decides. The approver sees the tool name, capability set, session id, and the SHA-256 hash of the canonicalized arguments (the same hash the audit log stores) — not the argument values, so the approval surface is not a side channel for sensitive arguments.
- **Everything fails closed.** Policy `deny` (`CAPABILITY_DENIED`), refused approval (`APPROVAL_DENIED`), approval timeout (`APPROVAL_TIMEOUT`, a late verdict does not execute), approver throwing or returning a malformed verdict (`APPROVAL_ERROR`), and `requireApproval` with no approver configured (`APPROVAL_UNAVAILABLE`) all keep the handler from running.
- **Decisions are audited.** The audit entry and the result carry the effective `capabilities` and, when policy denied or approval was required, an `approval` record: action, outcome, approver identity, reason, argument hash, and decision time — in the same audit chain as the execution itself.

## Dry-run planning

An approver asked to bless a batch of tool calls should see what the batch would do before anything runs: which calls policy would deny, which need their approval, and what the batch would charge the session. `plan()` previews exactly that, with zero side effects:

```ts
const preview = sandbox.plan(
  [
    { tool: "lookup_order", args: { orderId: "ord_1" } },
    { tool: "delete_record", args: { id: "rec-1" } },
    { tool: "shell", args: { command: "cat /etc/passwd" } },
  ],
  { sessionId: "run-42" }, // batch default; a call may name its own session
);
// preview.entries[i]: { verdict: "allow" | "deny" | "needs-approval",
//   reason, errorCode?, capabilities?, needsApproval, approvalAvailable?,
//   estimated: { calls, costUnits, outputBytesCap }, projectedBudget? }
// preview.summary: { total, allow, deny, needsApproval,
//   estimatedCalls, estimatedCostUnits, estimatedOutputBytesCap }
// preview.sessions: projected end-of-batch snapshot per session touched
```

Semantics, precisely:

- **Same verdicts, shared code.** Planning runs the pre-execution gates in execution order — allowlist, argument validation, capability policy, session existence, session budget — and the budget verdict is the same shared function `execute` calls, fed simulated counters instead of real ones. Denials carry the same error codes execution would produce (`TOOL_NOT_ALLOWED`, `INVALID_ARGUMENTS`, `CAPABILITY_DENIED`, `SESSION_NOT_FOUND`, `BUDGET_EXHAUSTED` with `budgetDimension`).
- **Zero side effects.** Handlers never run, the approver is never consulted, no session budget is charged, and no execution audit entry is written. Verdicts land in a separate plan audit log (`planAuditLog()` / `planAuditNdjson()`), every entry marked `kind: "plan"` with its own sequence, so a dry run can never be mistaken for an execution. Plan reasons and validation issues are secret-scrubbed like error messages, and the scrub is counted on the plan audit entry.
- **`needs-approval` is a preview, not a prediction.** It means policy would hold the call for the approver; whether the human approves is not forecast. `approvalAvailable` says whether an approver is configured at all — when it is not, the reason names the `APPROVAL_UNAVAILABLE` fail-closed outcome execution would hit.
- **Budget simulation is cumulative and worst-case on bytes.** The batch is simulated sequentially, assuming approvals are granted: each `allow` / `needs-approval` call consumes simulated calls and cost and reserves its full effective output cap (tightened to the session's remaining byte allowance), so a later call that would cross a limit previews as `BUDGET_EXHAUSTED`. Denials consume nothing. `estimated.outputBytesCap` is that worst-case cap; real delivered bytes can only be at or under it. `projectedBudget` and `preview.sessions` show where each session would land under those assumptions; real counters never move.
- **A plan is a snapshot, not a promise.** Session usage, registry, or concurrency can change before the batch really runs. Concurrency is reported (`preview.concurrency: { active, maxConcurrent, saturated }`), not folded into verdicts: planning assumes sequential execution, so a saturated sandbox would still deny a call executed right now with `CONCURRENCY_LIMIT` even when its plan verdict is `allow`.
- Malformed batch entries (no tool name, invalid `maxOutputBytes`) deny per call with `MALFORMED_CALL` without sinking the rest of the batch; a non-array batch throws `ToolError` `INVALID_PLAN`.

## Saga compensation rollback

An agent task is rarely one tool call: reserve inventory, charge a card, book shipping. If step three fails, steps one and two have already changed the world, and "the model will figure it out" is not a rollback strategy. `executeSaga()` runs steps sequentially through the sandbox; when a step fails, the completed steps are compensated in reverse order — the classic saga pattern, with the sandbox as the execution substrate:

```ts
const saga = await sandbox.executeSaga(
  [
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
      // argsFrom derives compensation args from the step's result,
      // e.g. the charge id in its output:
      compensate: { tool: "refund", argsFrom: (r) => ({ id: parseChargeId(r.output) }) },
    },
    { name: "ship-box", tool: "ship", args: { id: "box-1" } },
  ],
  { sessionId: "run-42" }, // optional; every call runs in this session
);
// saga.status: "completed" | "rolled-back" | "rollback-incomplete"
// saga.steps: forward outcomes in order, including the failing step
// saga.compensations: per-step outcome in the order attempted
```

Semantics, precisely:

- **Any non-success triggers rollback.** Handler error, timeout, and every gate denial (allowlist, validation, capability, budget, concurrency) count as step failure; steps after the failure never run, and the failing step itself is never compensated — it did not complete.
- **Compensations are ordinary gated calls.** They go through `execute`, so policy can deny one, the session budget charges for them, and every forward and compensating call lands in the same audit log. A denied compensation surfaces as a `failed` compensation with the gate's error code, not as a crash.
- **Best-effort by default.** A failed compensation does not stop the remaining ones — undoing two of three steps beats undoing one. `compensation: "stop"` opts into halting at the first failure, leaving the rest `skipped`.
- **Uncompensated steps are named, never hidden.** A completed step with no declared compensation is reported as `uncompensated`, and any `failed` / `uncompensated` / `skipped` compensation makes the status `rollback-incomplete` — never dressed up as rolled back.
- **Shape errors fail before anything runs.** An empty step list, a missing tool name, both `args` and `argsFrom`, or a bad `compensation` mode throws `ToolError` `INVALID_SAGA` with zero handlers executed. Step failures themselves never throw; they are reported in the result after rollback.
- **Compensation is not atomicity.** Intermediate states are visible while the saga runs, and a process crash mid-saga leaves whatever was done done. Durable saga state belongs in the caller's own store; the audit log records every call either way.

## Secret redaction

Tools leak. A config dump, an upstream error echoing its auth header, a debug endpoint returning its own credentials — whatever a handler returns goes straight into the model's context and, via error messages and approval reasons, into logs. Redaction is on by default (`strict`):

```ts
sandbox.register({
  name: "dump_config",
  description: "Return service configuration",
  capabilities: ["read"],
  inputSchema: { type: "object", properties: {} },
  handler: async () => "region=eu api_key=sk-example-not-a-real-key-123456",
});

const result = await sandbox.execute("dump_config", {});
// result.output:     "region=eu api_key=[REDACTED:api-key]"
// result.redactions: { mode: "strict", total: 1, byCategory: { "api-key": 1 } }
```

Semantics, precisely:

- **Three surfaces, one engine.** Tool output (scrubbed before the output cap, so truncation and byte accounting operate on the delivered text), error messages and validation issues, and audit free text (approver identity and reason) all pass through the same scrubber. No verdict path returns unscrubbed text in strict mode.
- **Known shapes first.** PEM private-key blocks (an unterminated block is redacted to end of text), `Bearer` tokens, `sk-`-style API keys, Stripe-style `sk_live_`/`rk_test_` keys, AWS access key ids, GitHub tokens, and secret-named assignments (`api_key=...`, `"access_token": "..."`, `password: ...` — the field name survives, the value does not).
- **Then an entropy heuristic.** Opaque tokens of 32+ characters that mix at least three character classes and clear 4.2 bits/char of Shannon entropy are redacted as `high-entropy`. UUIDs and pure-hex digests (SHA-256 hashes, git SHAs) are explicitly exempt, so ordinary identifiers pass through untouched.
- **Placeholders keep the category** (`[REDACTED:api-key]`) so the model can tell something was removed and what kind of thing it was. Counts are reported per category on both the result and the audit entry (`redactions: { mode, total, byCategory }`); the original values are never retained.
- **Opting out is explicit and audited.** Set `redaction: "off"` on a tool (or sandbox-wide via `new ToolCallSandbox({ redaction: "off" })`, with per-tool `"strict"` to tighten back). Every audit entry records the effective mode, so an unscrubbed tool is visible in the log rather than silent. The standalone `redactSecrets(text)` is exported for scrubbing text outside the sandbox.

## Demo output

Actual output from `npm run demo` (timestamps and durations vary per run):

```
#1 calculator -> allow "11"
#2 shell -> deny TOOL_NOT_ALLOWED: tool "shell" is not registered
#3 read_file -> error PATH_OUTSIDE_ROOT: path escapes the sandbox root: /tmp/sandbox-outside-U8Zfus/secret.txt
#4 read_file -> allow (truncated) "{\"description\":\"Zero-dependency tool-call sandbox for LLM agents"
#5 calculator -> error INVALID_EXPRESSION: expected a number at position 0
#6 slow_echo -> timeout TIMEOUT: tool "slow_echo" exceeded its 50ms timeout
#7 slow_echo -> allow (truncated) "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"

Session budget (agent loop hits the wall):
#8 calculator [demo-loop] -> allow "2" | remaining calls=2 bytes=63 cost=2
#9 calculator [demo-loop] -> allow "4" | remaining calls=1 bytes=62 cost=1
#10 calculator [demo-loop] -> allow "6" | remaining calls=0 bytes=61 cost=0
#11 calculator [demo-loop] -> deny BUDGET_EXHAUSTED (calls): session "demo-loop" call budget exhausted (3/3 calls used) | remaining calls=0 bytes=61 cost=0

Capability policy (destructive tool needs a human):
  plan delete_record -> needs-approval | estimated calls=1 cost=1 | records left=1, approvals asked=0
  plan shell -> deny TOOL_NOT_ALLOWED | estimated calls=0 cost=0 | records left=1, approvals asked=0
  approval requested: delete_record [destructive] argsHash=c5e1b40b2dc9…
#1 delete_record -> deny APPROVAL_DENIED: approval denied for tool "delete_record" (destructive); not executed | records left=1
  approval requested: delete_record [destructive] argsHash=c5e1b40b2dc9…
#2 delete_record -> allow "deleted rec-1" | records left=0

Saga compensation rollback (shipping fails, undo in reverse):
  step reserve-room -> allow
  step charge-card -> allow
  step ship-box -> error TOOL_ERROR
  compensate charge-card via refund -> compensated
  compensate reserve-room via release -> compensated
  saga status=rolled-back | ledger=reserved:room-1, charged:pay-1, refunded:pay-1, released:room-1

Audit trail (NDJSON):
{"seq":1,"timestamp":"2026-12-21T06:37:37.166Z","tool":"calculator","argsHash":"a5adae52cd195f3ec6afb37834f2cc0c15b901c90db70fabf48de92b1bfabdc6","decision":"allow","durationMs":1,"truncated":false,"outputBytes":2,"redactions":{"mode":"strict","total":0,"byCategory":{}}}
{"seq":2,"timestamp":"2026-12-21T06:37:37.171Z","tool":"shell","argsHash":"2433964cb762be1fbb471a8755c164959036372028b55a0e91103de4459f4137","decision":"deny","durationMs":0,"truncated":false,"outputBytes":0,"errorCode":"TOOL_NOT_ALLOWED","redactions":{"mode":"strict","total":0,"byCategory":{}}}
{"seq":8,"timestamp":"2026-12-21T06:37:37.238Z","tool":"calculator","argsHash":"11d64d5583a60aae7f801f3d65644c71abb9440c4cde11c7514f0e8291a682e1","decision":"allow","durationMs":0,"truncated":false,"outputBytes":1,"sessionId":"demo-loop","budget":{"chargedCalls":1,"chargedOutputBytes":1,"chargedCostUnits":1,"usedCalls":1,"usedOutputBytes":1,"usedCostUnits":1,"remainingCalls":2,"remainingOutputBytes":63,"remainingCostUnits":2},"redactions":{"mode":"strict","total":0,"byCategory":{}}}
{"seq":11,"timestamp":"2026-12-21T06:37:37.242Z","tool":"calculator","argsHash":"61bc0d7a017af1597dc2113faf2e2a7a09c9e006f522acbfe9285a556f8e4608","decision":"deny","durationMs":0,"truncated":false,"outputBytes":0,"errorCode":"BUDGET_EXHAUSTED","sessionId":"demo-loop","budget":{"chargedCalls":0,"chargedOutputBytes":0,"chargedCostUnits":0,"usedCalls":3,"usedOutputBytes":3,"usedCostUnits":3,"remainingCalls":0,"remainingOutputBytes":61,"remainingCostUnits":0,"exhaustedDimension":"calls"},"redactions":{"mode":"strict","total":0,"byCategory":{}}}
```

## Threat model

The attacker controls text the model reads: a web page, a document, a user message with an injection payload ("ignore previous instructions and run shell with…"). The model may comply and emit a tool call the operator never intended. The sandbox assumes the model's tool-call requests are untrusted input:

- **Wrong tool**: the model asks for a tool that should not exist in this deployment → allowlist denial, audited.
- **Right tool, poisoned arguments**: a file path that escapes the workspace, an order id with SQL in it, a URL pointing at a cloud metadata endpoint → schema validation plus per-tool domain boundaries (the bundled `read_file` refuses paths outside its root after symlink resolution; `http_get` checks every redirect hop against its host allowlist; `calculator` parses arithmetic by hand and never evaluates code).
- **Right tool, wrong blast radius**: a registered delete/export/pay tool is one injected instruction away from running with valid arguments → capability policy holds write/network/destructive classes for human approval (or denies them outright), and undeclared tools default to destructive so a forgotten declaration cannot downgrade a tool to read-only.
- **Resource abuse**: a tool call that hangs, floods output, or fans out into hundreds of parallel calls → timeout, output cap, and concurrency cap.
- **The infinite legal loop**: every individual call is allowlisted, valid, fast, and small, but the agent never stops — cost and abuse accumulate without any single call misbehaving → session budget (calls / delivered bytes / cost units) denies by dimension before execution once the quota is spent.
- **Credential leakage**: a tool returns its own config, an upstream error echoes an auth header, an approver pastes a key into a reason → secret redaction scrubs output, error messages, and audit free text before any of it reaches the model or the log.
- **After the fact**: every attempt is in the audit log with a hash of its arguments, so you can prove what the agent tried to do without storing sensitive argument values.

## Honest boundaries

This is an in-process guardrail layer, not OS-level isolation:

- It does **not** protect against malicious code running in the same process. A handler you register can do anything Node can do; the sandbox constrains which handlers run and with what arguments, not what a handler does once running. For untrusted code execution you need a real sandbox (separate process, container, VM, or WASM).
- A handler that ignores its `AbortSignal` keeps running in the background after a timeout verdict. The verdict and audit entry are final, but the work itself is not forcibly killed — handlers should honor the signal.
- The schema validator is a deliberate subset of JSON Schema (no `$ref`, no `oneOf`/`anyOf`, no format assertions). It covers the checks that matter at a tool boundary; it is not a general-purpose validator.
- The audit log is an in-memory bounded ring (default 1,000 entries). Ship `auditNdjson()` to your log pipeline if you need durability.
- The approver is an injected callback; there is no built-in approval UI, queue, or identity system. `approver` names in the audit log are whatever your callback returns — authenticate the human in your own review surface. Capabilities are declarations by the tool author: a tool that declares `read` but secretly writes is lying to the policy, and the sandbox cannot detect that (same trust boundary as handlers themselves).
- Redaction is shape-and-entropy heuristics, not complete DLP. A secret with an unusual shape, split across lines, or encoded (base64 of a key is just another high-entropy token only if it clears the guards) can pass. Treat it as a safety net for common leak paths; do not hand tools credentials they do not need.
- A dry-run plan previews verdicts against current state; it does not reserve budget, hold approvals, or guarantee the same verdicts at execution time if state changes in between. Byte estimates are worst-case caps, not predicted output sizes.
- Saga rollback is compensation, not atomicity: intermediate states are visible to the world while a saga runs, a process crash mid-saga leaves completed steps completed, and a step whose compensation is missing or itself fails is reported as `rollback-incomplete` for a human or a reconciler to finish. There is no durable saga journal in the sandbox.
- Session budgets are in-process metering: counters live in this sandbox instance and reset with the process. `costUnits` is a declarative per-tool estimate declared by the tool author, not measured billing — a tool that secretly does expensive work still charges only its declared units. Budgets bound aggregate volume, not the cost of any single handler's internals.

## API

| Export | Purpose |
| --- | --- |
| `ToolCallSandbox` | Registry + gated execution + audit log. Options: `defaultTimeoutMs`, `defaultMaxOutputBytes`, `maxConcurrent`, `auditCapacity`, injectable `now` clock, default `sessionBudget`, `capabilityPolicy`, `approver`, `approvalTimeoutMs`, `redaction` (default `"strict"`). |
| `sandbox.register(tool)` | Add a tool: `name`, `description`, `inputSchema`, optional `timeoutMs` / `maxOutputBytes` / `costUnits` (default 1) / `capabilities` (default `["destructive"]`) / `redaction` (`"strict"` default, `"off"` explicit and audited), `handler(args, { signal, tool, sessionId? })`. |
| `sandbox.execute(name, args, opts?)` | Run one gated call. `opts` may carry `sessionId` to run inside a budgeted session. Returns `ExecutionResult` with `decision` (`allow` / `deny` / `timeout` / `error`), `output`, `truncated`, `errorCode`, `validationIssues`, `durationMs`, `auditSeq`, plus `budget` snapshot and `budgetDimension` for session calls, `capabilities` / `approval` when the capability gate is enabled, and `redactions` counts on every result. |
| `sandbox.plan(calls, opts?)` | Dry-run a batch (`{ tool, args, sessionId?, maxOutputBytes? }[]`, batch-default `sessionId` in `opts`): per-call `allow` / `deny` / `needs-approval` verdicts with reasons, error codes, estimated charges, and projected session snapshots. Executes nothing, charges nothing, asks no approver. |
| `sandbox.executeSaga(steps, opts?)` | Multi-step saga with compensation rollback: steps (`{ name?, tool, args, timeoutMs?, maxOutputBytes?, compensate?: { tool, args? \| argsFrom? } }[]`) run sequentially through the gates; on failure, completed steps are compensated in reverse order through the same gates. `opts`: `sessionId`, `compensation: "continue" \| "stop"`. Returns `SagaResult` (`completed` / `rolled-back` / `rollback-incomplete`). |
| `sandbox.planAuditLog()` / `sandbox.planAuditNdjson()` | Dry-run verdicts (`kind: "plan"`, own sequence), separate from the execution audit log. |
| `sandbox.openSession(id, budget?)` | Open an isolated budgeted session (`maxCalls` / `maxOutputBytes` / `maxCostUnits`, at least one). Returns the initial `BudgetSnapshot`. |
| `sandbox.budgetSnapshot(id)` | Current usage and remaining quota, or `undefined` for an unknown session. |
| `sandbox.resetSession(id)` | Zero a session's usage counters, keeping its limits. |
| `sandbox.auditLog()` / `sandbox.auditNdjson()` | Audit entries (defensive copies) or NDJSON export. |
| `redactSecrets(text)` | Standalone secret scrubber: returns scrubbed text plus per-category counts, never the values. |
| `validate(value, schema)` | The standalone argument validator; returns `ValidationIssue[]` with `path`, `code`, `message`. |
| `hashArgs(args)` / `canonicalJson(value)` | Canonical JSON (sorted keys) and its SHA-256 hash, as used by the audit log. |
| `createReadFileTool(rootDir)` | Example tool: UTF-8 file reads confined to a root directory (symlink-aware). |
| `createCalculatorTool()` | Example tool: arithmetic evaluator (`+ - * / %`, parentheses), no `eval`. |
| `createHttpGetTool({ allowedHosts, fetchImpl? })` | Example tool: HTTP GET with a host allowlist enforced on the initial URL and every redirect. `fetchImpl` is injectable for tests. |
| `ToolError` | Typed error with a stable `code`; handlers throw it to control their `errorCode`. |

Error codes: `TOOL_NOT_ALLOWED`, `INVALID_ARGUMENTS`, `CAPABILITY_DENIED`, `APPROVAL_DENIED`, `APPROVAL_TIMEOUT`, `APPROVAL_UNAVAILABLE`, `APPROVAL_ERROR`, `BUDGET_EXHAUSTED` (with `budgetDimension`), `SESSION_NOT_FOUND`, `CONCURRENCY_LIMIT`, `MALFORMED_CALL` (plan entries; a non-array plan batch throws `INVALID_PLAN`; a malformed saga throws `INVALID_SAGA` before any handler runs), `TIMEOUT`, `OUTPUT_NOT_SERIALIZABLE`, plus tool-specific codes (`PATH_OUTSIDE_ROOT`, `HOST_NOT_ALLOWED`, `DIVISION_BY_ZERO`, …). Session management throws `ToolError` with `INVALID_BUDGET` / `INVALID_SESSION` / `SESSION_EXISTS` / `SESSION_NOT_FOUND` on misuse; invalid capability declarations throw `INVALID_TOOL` and invalid policy throws `INVALID_POLICY`.

## Tests

117 tests cover the gates end to end: unregistered-tool denial, each validation failure class, timeout verdicts with and without signal cooperation, byte-exact truncation (including multi-byte UTF-8), the concurrency cap, audit completeness and canonical hashing, session budgets (each dimension's denial, exact-limit admission, over-budget handlers never running, session isolation and reset, audit recompute, atomic reservation under concurrency), capability policy (undeclared-as-destructive approval, deny/strictest-wins, approval refusal/timeout/error/malformed/unavailable all fail-closed with handlers never running, approval audit records, no budget charge on refusal), secret redaction (each credential shape, secret-named assignments counted once, entropy heuristic with UUID/hash exemptions, output/error/validation/approval surfaces, redaction before truncation, explicit off recorded in audit), saga compensation rollback (reverse-order undo judged against a ground-truth ledger, denial/timeout-triggered rollback, best-effort vs stop-on-failure compensation, uncompensated steps named, `argsFrom` derivation and failure, compensations gated and budget-charged like any call, malformed sagas throwing before any handler runs), dry-run planning (zero execution/charge/approval, verdict and error-code consistency with sequential execution, cumulative budget simulation per dimension, byte-cap tightening, separate plan audit, malformed entries, concurrency reporting), and the three example tools' domain boundaries (path traversal, expression injection, redirect-to-attacker-host).

## License

MIT
