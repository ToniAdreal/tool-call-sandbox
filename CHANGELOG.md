# Changelog

## 0.1.0

- Initial release: `ToolCallSandbox` with five execution gates (allowlist, schema validation, concurrency cap, timeout with `AbortSignal` propagation, output byte cap with truncation flag) and a bounded audit ring with canonical-argument SHA-256 hashes and NDJSON export.
- Hand-written JSON-Schema-style validator (`validate`) covering types, required fields, length/range bounds, enums, patterns, array sizes, and additional-property rejection.
- Example tools: root-confined `read_file`, hand-parsed `calculator`, and host-allowlisted `http_get` with redirect checks.
- 35 tests; `npm run demo` prints a worked audit trail.
