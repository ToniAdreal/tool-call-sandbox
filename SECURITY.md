# Security

`tool-call-sandbox` is a guardrail layer for LLM agent tool calls. It constrains which registered tools run, validates their arguments, bounds their time, concurrency, and output, and audits every attempt.

What it does not do:

- It is not OS-level isolation. It does not protect against malicious code in the same process, and a registered handler runs with full Node privileges. Use a process/container/VM boundary for untrusted code.
- A handler that ignores its `AbortSignal` continues in the background after a timeout verdict.
- The argument validator implements a subset of JSON Schema; see the README for the exact coverage.

The bundled example tools enforce their own boundaries (root-confined file reads with symlink resolution, a hand-written arithmetic parser, a redirect-aware host allowlist), but they are examples: review and adapt them before exposing them to a model.

If you find a way to make the sandbox execute an unregistered tool, skip validation, or lose an audit entry, please open a GitHub issue with a reproduction.
