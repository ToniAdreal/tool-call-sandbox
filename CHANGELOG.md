# Changelog

## Unreleased

- Dry-run planning: `sandbox.plan(calls, opts?)` previews a batch of tool calls with the full pre-execution verdict per call (`allow` / `deny` / `needs-approval`, reason, the same error codes execution produces, estimated calls/cost/output-byte cap, projected session snapshot) and zero side effects — handlers never run, the approver is never consulted, no budget is charged, and no execution audit entry is written. Budget simulation is cumulative across the batch (approvals assumed granted, bytes reserved at the full effective cap) through the same shared budget verdict `execute` uses, so previews cannot drift from the gate. Verdicts are recorded in a separate plan audit log (`planAuditLog()` / `planAuditNdjson()`, `kind: "plan"`, own sequence); concurrency saturation is reported in the result rather than folded into verdicts. The demo now previews the destructive delete before asking for approval.
- 102 tests (15 new dry-run plan tests); `tsc --noEmit` clean.

- Capability policy and human approval gates: tools declare `capabilities` (`read` / `write` / `network` / `destructive`, undeclared defaults to destructive, bundled tools declare theirs); `capabilityPolicy` maps capability classes and individual tools to `allow` / `deny` / `requireApproval` with strictest-action-wins (per-tool entries can only tighten). The injected `approver` callback receives the tool, capability set, session id, and canonical-args hash (never argument values) and must approve before execution, budget reservation, or the concurrency slot; refusal, timeout (`approvalTimeoutMs`, default 30s), approver error, malformed verdict, and missing approver all fail closed with named codes (`CAPABILITY_DENIED`, `APPROVAL_DENIED`, `APPROVAL_TIMEOUT`, `APPROVAL_ERROR`, `APPROVAL_UNAVAILABLE`). Approval decisions (approver, reason, args hash, outcome) are recorded on the audit entry. The gate is opt-in: with no policy and no approver, behavior is unchanged. The demo now shows a destructive tool refused, then approved.
- 72 tests (18 new capability-policy tests); `tsc --noEmit` clean.

- Session-level tool-call budgets: `openSession(id, budget)` with `maxCalls` / `maxOutputBytes` / `maxCostUnits` quotas, checked and reserved before execution so an over-budget call is denied by dimension (`BUDGET_EXHAUSTED`) without its handler running. Tools declare `costUnits` (default 1); the byte quota is a hard cumulative cap on delivered output enforced through per-call cap tightening and in-flight reservations. `budgetSnapshot` / `resetSession` manage sessions; every session audit entry carries its charges and remaining-quota snapshot. The demo now shows an agent loop hitting the budget wall.

## 0.1.0

- Initial release: `ToolCallSandbox` with five execution gates (allowlist, schema validation, concurrency cap, timeout with `AbortSignal` propagation, output byte cap with truncation flag) and a bounded audit ring with canonical-argument SHA-256 hashes and NDJSON export.
- Hand-written JSON-Schema-style validator (`validate`) covering types, required fields, length/range bounds, enums, patterns, array sizes, and additional-property rejection.
- Example tools: root-confined `read_file`, hand-parsed `calculator`, and host-allowlisted `http_get` with redirect checks.
- 35 tests; `npm run demo` prints a worked audit trail.
