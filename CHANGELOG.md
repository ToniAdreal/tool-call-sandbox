# Changelog

## Unreleased

- Session-level tool-call budgets: `openSession(id, budget)` with `maxCalls` / `maxOutputBytes` / `maxCostUnits` quotas, checked and reserved before execution so an over-budget call is denied by dimension (`BUDGET_EXHAUSTED`) without its handler running. Tools declare `costUnits` (default 1); the byte quota is a hard cumulative cap on delivered output enforced through per-call cap tightening and in-flight reservations. `budgetSnapshot` / `resetSession` manage sessions; every session audit entry carries its charges and remaining-quota snapshot. The demo now shows an agent loop hitting the budget wall.
- 54 tests (19 new session-budget tests); `tsc --noEmit` clean.

## 0.1.0

- Initial release: `ToolCallSandbox` with five execution gates (allowlist, schema validation, concurrency cap, timeout with `AbortSignal` propagation, output byte cap with truncation flag) and a bounded audit ring with canonical-argument SHA-256 hashes and NDJSON export.
- Hand-written JSON-Schema-style validator (`validate`) covering types, required fields, length/range bounds, enums, patterns, array sizes, and additional-property rejection.
- Example tools: root-confined `read_file`, hand-parsed `calculator`, and host-allowlisted `http_get` with redirect checks.
- 35 tests; `npm run demo` prints a worked audit trail.
