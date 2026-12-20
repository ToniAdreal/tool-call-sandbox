# tool-call-sandbox

A zero-dependency TypeScript sandbox for LLM agent tool calls: allowlisted tools, schema-validated arguments, per-call timeouts, bounded output, and a complete audit trail of every execution attempt.

Node ≥ 20. No runtime dependencies.

## Why

An LLM agent that can call tools is one prompt injection away from calling the wrong tool with the wrong arguments. The model is not a security boundary; the code that executes its tool calls has to be. This library puts five gates between a model's tool-call request and your handler:

1. **Allowlist** — only registered tool names can run. A request for `shell` when no shell tool exists is denied before anything executes.
2. **Argument validation** — arguments are checked against a JSON-Schema-style schema (types, required fields, string length, numeric ranges, enums, additional-property rejection) by a hand-written validator.
3. **Concurrency cap** — simultaneous executions are bounded; excess calls are denied rather than queued into unbounded pending work.
4. **Timeout** — each call gets a deadline. The deadline fires an `AbortSignal` into the handler, and the timeout verdict stands even if the handler ignores the signal.
5. **Output cap** — serialized output is truncated to a byte budget and flagged `truncated`, so a tool cannot flood the model's context (or your logs) with megabytes of text.

Every call — allowed, denied, timed out, or errored — produces an audit entry: sequence number, timestamp, tool name, a SHA-256 hash of the canonicalized arguments (never the argument values), the verdict, and the duration.

## Quickstart

```bash
npm install
npm test     # 35 tests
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

Audit trail (NDJSON):
{"seq":1,"timestamp":"2026-12-20T04:33:45.087Z","tool":"calculator","argsHash":"a5adae52cd195f3ec6afb37834f2cc0c15b901c90db70fabf48de92b1bfabdc6","decision":"allow","durationMs":2,"truncated":false,"outputBytes":2}
{"seq":2,"timestamp":"2026-12-20T04:33:45.090Z","tool":"shell","argsHash":"2433964cb762be1fbb471a8755c164959036372028b55a0e91103de4459f4137","decision":"deny","durationMs":0,"truncated":false,"outputBytes":0,"errorCode":"TOOL_NOT_ALLOWED"}
{"seq":6,"timestamp":"2026-12-20T04:33:45.145Z","tool":"slow_echo","argsHash":"2a7d13f45eba5031c751b57886431ed6be8a01481096fdf9dfa1e58b317aedb2","decision":"timeout","durationMs":52,"truncated":false,"outputBytes":0,"errorCode":"TIMEOUT"}
```

## Threat model

The attacker controls text the model reads: a web page, a document, a user message with an injection payload ("ignore previous instructions and run shell with…"). The model may comply and emit a tool call the operator never intended. The sandbox assumes the model's tool-call requests are untrusted input:

- **Wrong tool**: the model asks for a tool that should not exist in this deployment → allowlist denial, audited.
- **Right tool, poisoned arguments**: a file path that escapes the workspace, an order id with SQL in it, a URL pointing at a cloud metadata endpoint → schema validation plus per-tool domain boundaries (the bundled `read_file` refuses paths outside its root after symlink resolution; `http_get` checks every redirect hop against its host allowlist; `calculator` parses arithmetic by hand and never evaluates code).
- **Resource abuse**: a tool call that hangs, floods output, or fans out into hundreds of parallel calls → timeout, output cap, and concurrency cap.
- **After the fact**: every attempt is in the audit log with a hash of its arguments, so you can prove what the agent tried to do without storing sensitive argument values.

## Honest boundaries

This is an in-process guardrail layer, not OS-level isolation:

- It does **not** protect against malicious code running in the same process. A handler you register can do anything Node can do; the sandbox constrains which handlers run and with what arguments, not what a handler does once running. For untrusted code execution you need a real sandbox (separate process, container, VM, or WASM).
- A handler that ignores its `AbortSignal` keeps running in the background after a timeout verdict. The verdict and audit entry are final, but the work itself is not forcibly killed — handlers should honor the signal.
- The schema validator is a deliberate subset of JSON Schema (no `$ref`, no `oneOf`/`anyOf`, no format assertions). It covers the checks that matter at a tool boundary; it is not a general-purpose validator.
- The audit log is an in-memory bounded ring (default 1,000 entries). Ship `auditNdjson()` to your log pipeline if you need durability.

## API

| Export | Purpose |
| --- | --- |
| `ToolCallSandbox` | Registry + gated execution + audit log. Options: `defaultTimeoutMs`, `defaultMaxOutputBytes`, `maxConcurrent`, `auditCapacity`, injectable `now` clock. |
| `sandbox.register(tool)` | Add a tool: `name`, `description`, `inputSchema`, optional `timeoutMs` / `maxOutputBytes`, `handler(args, { signal, tool })`. |
| `sandbox.execute(name, args, opts?)` | Run one gated call. Returns `ExecutionResult` with `decision` (`allow` / `deny` / `timeout` / `error`), `output`, `truncated`, `errorCode`, `validationIssues`, `durationMs`, `auditSeq`. |
| `sandbox.auditLog()` / `sandbox.auditNdjson()` | Audit entries (defensive copies) or NDJSON export. |
| `validate(value, schema)` | The standalone argument validator; returns `ValidationIssue[]` with `path`, `code`, `message`. |
| `hashArgs(args)` / `canonicalJson(value)` | Canonical JSON (sorted keys) and its SHA-256 hash, as used by the audit log. |
| `createReadFileTool(rootDir)` | Example tool: UTF-8 file reads confined to a root directory (symlink-aware). |
| `createCalculatorTool()` | Example tool: arithmetic evaluator (`+ - * / %`, parentheses), no `eval`. |
| `createHttpGetTool({ allowedHosts, fetchImpl? })` | Example tool: HTTP GET with a host allowlist enforced on the initial URL and every redirect. `fetchImpl` is injectable for tests. |
| `ToolError` | Typed error with a stable `code`; handlers throw it to control their `errorCode`. |

Error codes: `TOOL_NOT_ALLOWED`, `INVALID_ARGUMENTS`, `CONCURRENCY_LIMIT`, `TIMEOUT`, `OUTPUT_NOT_SERIALIZABLE`, plus tool-specific codes (`PATH_OUTSIDE_ROOT`, `HOST_NOT_ALLOWED`, `DIVISION_BY_ZERO`, …).

## Tests

35 tests cover the gates end to end: unregistered-tool denial, each validation failure class, timeout verdicts with and without signal cooperation, byte-exact truncation (including multi-byte UTF-8), the concurrency cap, audit completeness and canonical hashing, and the three example tools' domain boundaries (path traversal, expression injection, redirect-to-attacker-host).

## License

MIT
