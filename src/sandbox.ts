import { createHash } from "node:crypto";
import { validate, type Schema, type ValidationIssue } from "./validate.js";
import {
  emptyRedactionSummary,
  mergeRedactionSummaries,
  redactSecrets,
  type RedactionMode,
  type RedactionSummary,
} from "./redact.js";
import { executeSaga, type SagaOptions, type SagaResult, type SagaStep } from "./saga.js";
import {
  CircuitBreaker,
  backoffDelayMs,
  isRetryable,
  normalizeResilience,
  type CircuitSnapshot,
  type NormalizedResiliencePolicy,
  type ResilienceAudit,
  type ResiliencePolicy,
  type ResilienceReport,
  type ResilienceStopReason,
} from "./resilience.js";
import {
  CAPABILITY_ORDER,
  cloneManifestValue,
  fingerprintToolManifest,
  normalizeCapabilities,
  toolManifestOf,
  type ManifestAudit,
  type ManifestDrift,
  type ManifestField,
  type ManifestHistoryEvent,
  type ManifestSnapshot,
  type ToolManifest,
  type ToolManifestFingerprint,
} from "./manifest.js";
import {
  TokenBucket,
  normalizePrincipal,
  normalizeSandboxRateLimit,
  normalizeToolRateLimit,
  type NormalizedRateLimitPolicy,
  type NormalizedSandboxRateLimitPolicy,
  type RateLimitAudit,
  type RateLimitDimension,
  type RateLimitReport,
  type SandboxRateLimitPolicy,
} from "./ratelimit.js";
import {
  applyOutputQuarantine,
  normalizeOutputQuarantine,
  type NormalizedOutputQuarantinePolicy,
  type OutputQuarantinePolicy,
  type QuarantineSummary,
} from "./quarantine.js";
import {
  copyPiiSummary,
  emptyPiiSummary,
  guardPiiEgress,
  normalizePiiEgress,
  type NormalizedPiiEgressPolicy,
  type PiiEgressPolicy,
  type PiiEgressSummary,
} from "./pii.js";
import {
  CostAccountant,
  normalizeCostBudget,
  normalizeToolPrice,
  settledChargeMicroUnits,
  worstCaseChargeMicroUnits,
  type CostAudit,
  type CostBudgetPolicy,
  type CostLedgerEntry,
  type CostReservation,
  type NormalizedCostBudgetPolicy,
  type NormalizedToolPrice,
  type PriceBasis,
  type SpendReport,
  type ToolPrice,
} from "./cost.js";
import {
  DelegationRegistry,
  type DelegationAudit,
  type DelegationGrant,
  type DelegationReservation,
  type DelegationRootSpec,
  type DelegationSpec,
} from "./delegation.js";

export type {
  DelegationArgConstraint,
  DelegationArgConstraints,
  DelegationAudit,
  DelegationBudget,
  DelegationChainLink,
  DelegationGrant,
  DelegationRootSpec,
  DelegationSpec,
  DelegationStatus,
} from "./delegation.js";

export type {
  ManifestAudit,
  ManifestDrift,
  ManifestField,
  ManifestHistoryEvent,
  ManifestHistoryEventType,
  ManifestSnapshot,
  ManifestStatus,
  ToolManifest,
  ToolManifestFingerprint,
} from "./manifest.js";

export type {
  CircuitBreakerPolicy,
  CircuitSnapshot,
  CircuitState,
  NormalizedCircuitBreakerPolicy,
  NormalizedResiliencePolicy,
  NormalizedRetryPolicy,
  ResilienceAudit,
  ResiliencePolicy,
  ResilienceReport,
  ResilienceStopReason,
  RetryPolicy,
} from "./resilience.js";

export type { RedactionCategory, RedactionMode, RedactionSummary } from "./redact.js";
export type {
  NormalizedOutputQuarantinePolicy,
  OutputQuarantinePolicy,
  OutputTrust,
  QuarantineCategory,
  QuarantineFinding,
  QuarantineMode,
  QuarantineResult,
  QuarantineSeverity,
  QuarantineSummary,
  QuarantineVerdict,
} from "./quarantine.js";

export type {
  NormalizedPiiEgressPolicy,
  PiiCategory,
  PiiEgressMode,
  PiiEgressPolicy,
  PiiEgressSummary,
  PiiFinding,
  PiiVerdict,
} from "./pii.js";
export type {
  CostAudit,
  CostBudgetPolicy,
  CostBudgetWindow,
  CostLedgerEntry,
  NormalizedCostBudgetPolicy,
  NormalizedToolPrice,
  PriceBasis,
  PrincipalCostBudget,
  PrincipalSpendReport,
  SpendReport,
  ToolPrice,
  ToolSpendReport,
} from "./cost.js";

export type {
  NormalizedRateLimitPolicy,
  NormalizedSandboxRateLimitPolicy,
  PrincipalRateLimitReport,
  RateLimitAudit,
  RateLimitBucketSnapshot,
  RateLimitDimension,
  RateLimitPolicy,
  RateLimitReport,
  SandboxRateLimitPolicy,
  ToolRateLimitReport,
} from "./ratelimit.js";

/**
 * In-process tool-call sandbox for LLM agents.
 *
 * Every execution passes the same gates, in order:
 *   1. allowlist  — only registered tool names may run at all
 *   2. manifest   — the tool's pinned manifest (name, description,
 *                   input schema, capabilities) must still match the
 *                   last presented definition; rug-pull drift blocks
 *                   fail-closed before validation or approval
 *   3. validation — arguments must satisfy the tool's schema
 *   4. pii egress — when a policy applies, argument strings are
 *                   scanned for personal data (email, phone, card,
 *                   IBAN, SSN) before anything downstream sees
 *                   them: block denies, mask substitutes
 *                   placeholders, audit only records. Runs before
 *                   delegation and approval, so both judge the
 *                   arguments the handler would actually receive
 *   5. delegation — a call carrying a `delegationId` must sit inside
 *                   the subagent grant's narrowed authority (tool
 *                   subset, argument constraints, budget share,
 *                   expiry, depth); revoking any ancestor cascades.
 *                   Checked before approval, so an out-of-scope
 *                   subagent call never reaches an approver
 *   6. capability — declared tool capabilities (read / write / network /
 *                   destructive) are checked against policy; destructive
 *                   calls can require human approval before execution
 *   7. rate limit — per-tool and per-principal token buckets bound
 *                   call rate; tokens are charged only on admitted
 *                   calls, so earlier denials spend nothing and a
 *                   rate-limited call spends no session budget
 *   8. budget     — session quotas (calls / delivered bytes / cost units)
 *                   are checked and reserved before anything executes
 *   9. cost       — a priced tool's worst-case money charge is checked
 *                   against the principal's per-day / per-session cost
 *                   budget; admitted charges land in the spend ledger
 *  10. concurrency — a hard cap on simultaneous executions
 *  11. timeout    — a per-call deadline, propagated via AbortSignal
 *  12. redaction  — secrets are scrubbed from output, error
 *                   messages, and audit free text (strict by
 *                   default; a tool may explicitly opt out, and
 *                   the opt-out itself is written to the audit log)
 *  13. quarantine — output from a tool declared untrusted
 *                   (third-party content) is scanned for
 *                   prompt-injection shapes and wrapped, stripped,
 *                   or withheld before it reaches the model
 *  14. output cap — serialized output is truncated to a byte budget
 *
 * Every call, allowed or not, produces an audit entry. The audit log
 * stores a SHA-256 hash of the canonicalized arguments, never the
 * argument values themselves.
 *
 * `plan()` is the dry-run counterpart: it runs the same pre-execution
 * verdicts (allowlist, manifest, validation, pii egress, capability, session budget) over a
 * batch without executing handlers, charging budgets, or asking the
 * approver, so a human can preview a batch before approving it.
 * Plan verdicts land in a separate, clearly marked plan audit log.
 *
 * `executeSaga()` runs a multi-step workflow with compensation
 * rollback: a failed step compensates the completed steps in
 * reverse order, every call through the same gates and audit log.
 *
 * Tools may opt into per-tool resilience (`resilience` on the tool
 * definition): retry with exponential backoff and full jitter
 * (idempotent tools only; every attempt is a full gated, audited,
 * budget-charged execution, and gate denials are never retried),
 * and a circuit breaker that fails fast with `CIRCUIT_OPEN` after
 * consecutive handler failures and admits a single half-open probe
 * after its reset window. See `resilience.ts` for exact semantics.
 *
 * A handler may instead return an `AsyncIterable<string>` for
 * streaming output (log tailing, generative tools): chunks are
 * redacted incrementally — a trailing risky suffix is held back so a
 * secret split across chunks is still scrubbed whole — delivered as
 * they clear, and charged per delivered byte against the same
 * output cap / session byte budget. Exhausting that budget
 * mid-stream cuts the stream off with `STREAM_BUDGET_EXHAUSTED`
 * instead of silently truncating at the end; timeout and caller
 * cancellation close the iterator the same way. Consume via
 * `executeStream()` or the `onChunk` execute option; plain
 * `execute()` collects the delivered text into `output`.
 *
 * Cost accounting is opt-in per tool: a tool may declare a unit
 * `price` (per call or per delivered byte, integer micro-units),
 * and every admitted execution appends a spend-ledger entry
 * naming the audit entry that incurred it; gate denials charge
 * nothing. An optional per-principal `costBudget` caps money
 * spend per UTC day and/or per session, denying with
 * `COST_BUDGET_EXHAUSTED` before any token or budget is spent.
 * Prices are operator-declared estimates, not provider invoices.
 * See `cost.ts`.
 *
 * Rate limiting is opt-in per dimension: a tool may declare its
 * own token bucket (`rateLimit`), the sandbox may set a per-tool
 * default and/or a per-principal bucket keyed on the caller-declared
 * `principal` execute option (session id as fallback; no identity
 * under a per-principal policy fails closed). Denials are
 * `RATE_LIMITED` with the governing dimension and an exact
 * `retryAfterMs` from the injected clock. See `ratelimit.ts`.
 *
 * Subagent delegation is opt-in per call: the operator issues a
 * root grant (`createDelegationRoot`), a parent agent delegates a
 * narrowed subset (`delegate` — tool subset, tightened argument
 * constraints, a budget share within its remaining budget, no
 * later expiry, bounded depth), and the subagent executes with
 * `delegationId`. Every admitted delegated call charges every
 * grant in the chain; revoking an ancestor denies descendants'
 * next calls. Grants are in-process policy objects, not signed
 * credentials. See `delegation.ts`.
 *
 * Registration pins each tool's manifest fingerprint (name,
 * description, input schema, capabilities). `refreshTool()` presents
 * an upstream re-listing: an identical manifest swaps the definition
 * in, while drift in any field parks the presented definition and
 * blocks execution with `TOOL_MANIFEST_DRIFT` — naming the changed
 * fields, never echoing the new text — until `reapproveToolManifest()`
 * re-pins it with human approval. See `manifest.ts`.
 *
 * This is a guardrail layer, not OS isolation: it does not protect
 * against malicious code running in the same process. See README.
 */

export type Decision = "allow" | "deny" | "timeout" | "error";

export interface ToolContext {
  signal: AbortSignal;
  tool: string;
  /** Session the call belongs to, when executed inside one. */
  sessionId?: string;
  /** Caller-declared principal identity, when one was supplied. */
  principal?: string;
  /** Delegation grant the call runs under, when one was supplied. */
  delegationId?: string;
}

/**
 * Handler result: any JSON-serializable value (or a string, delivered
 * as-is), or an `AsyncIterable<string>` for streaming output. A
 * streaming handler's chunks pass through incremental redaction and
 * per-byte budget charging; see `executeStream`.
 */
export type ToolHandler = (args: Record<string, unknown>, ctx: ToolContext) => Promise<unknown> | unknown;

/**
 * Characters of trailing stream text held back before delivery in
 * strict redaction mode. The sandbox holds the trailing "risky
 * suffix" — a token run, a secret-named assignment, a `Bearer`
 * prefix, an unterminated PEM block — that a later chunk could
 * complete into a credential shape, so a secret split across chunks
 * is scrubbed whole instead of leaking its first half. The hold is
 * capped at this window: a risky suffix longer than the window is
 * delivered from the front anyway, so a credential shape longer
 * than the window split at the wrong point is a known residual
 * risk (see README honest boundaries).
 */
export const STREAM_REDACTION_WINDOW_CHARS = 256;

/** One delivered slice of a streaming tool's output, post-redaction. */
export interface StreamChunk {
  /** Delivery order, starting at 0. Slices need not match handler chunks. */
  index: number;
  text: string;
  /** UTF-8 byte length of `text`. */
  bytes: number;
  /** Cumulative delivered bytes including this slice. */
  cumulativeBytes: number;
}

/** Why a stream stopped before its handler finished. */
export type StreamCutoff = "budget" | "timeout" | "cancelled" | "error";

/** Streaming accounting recorded on the result and the audit entry. */
export interface StreamAudit {
  /** Chunks the handler produced (consumed by the sandbox). */
  sourceChunks: number;
  /** Slices delivered to the caller (after redaction holdback). */
  deliveredChunks: number;
  /** Post-redaction bytes delivered; charged to the session budget. */
  deliveredBytes: number;
  /** Present when the stream was cut off before the handler finished. */
  cutoff?: StreamCutoff;
}

/** Events from `executeStream`: delivered slices, then the final result. */
export type StreamEvent =
  | { type: "chunk"; chunk: StreamChunk }
  | { type: "done"; result: ExecutionResult };

/**
 * What a tool can do to the world, declared by its author. A tool may
 * carry several capabilities (a network write is both). Undeclared
 * tools are treated as `destructive`: the conservative default, so a
 * tool that forgets to declare never silently inherits read access.
 */
export type ToolCapability = "read" | "write" | "network" | "destructive";

/** What policy does with a capability class. Strictest action wins. */
export type CapabilityAction = "allow" | "deny" | "requireApproval";

/**
 * Capability policy. `capabilities` sets the action per capability
 * class; `tools` sets a per-tool action. The effective action for a
 * call is the strictest of every applicable entry
 * (deny > requireApproval > allow), so a per-tool entry can tighten
 * a capability default but never loosen it, and vice versa.
 * Capabilities with no entry default to: read -> allow,
 * write / network / destructive -> requireApproval.
 */
export interface CapabilityPolicy {
  capabilities?: Partial<Record<ToolCapability, CapabilityAction>>;
  tools?: Record<string, CapabilityAction>;
  /**
   * m-of-n quorum approval, per capability class and/or per tool.
   * A quorum entry tightens its calls to `requireApproval` (it can
   * never loosen a `deny`); a per-tool quorum wins over capability
   * quorums, and among capability quorums the highest `required`
   * wins (ties: the smaller eligible pool, then capability order).
   */
  quorum?: {
    capabilities?: Partial<Record<ToolCapability, QuorumPolicy>>;
    tools?: Record<string, QuorumPolicy>;
  };
}

/**
 * m-of-n quorum approval policy: `required` (m) distinct eligible
 * approvers must approve within the approval window before the
 * handler runs. `approvers` is the eligible pool (n). Approver
 * identity is caller-declared (the name a decision carries, or the
 * eligible approver the request was addressed to for a bare
 * boolean); there is no built-in identity authentication, so the
 * caller's approver callback must authenticate the human in its
 * own review surface. Identities are normalized (trimmed,
 * whitespace-collapsed, lowercased) for eligibility and counting,
 * so case/whitespace variants of one person never count twice.
 */
export interface QuorumPolicy {
  /** Distinct eligible approvals needed (m), 1..approvers.length. */
  required: number;
  /** Eligible approver identities (n), at most 32, distinct after normalization. */
  approvers: string[];
  /**
   * Approval window in milliseconds from the first ask. Defaults
   * to the sandbox `approvalTimeoutMs`. Expiry before m distinct
   * approvals fails closed with `APPROVAL_QUORUM_TIMEOUT`.
   */
  windowMs?: number;
}

/** Quorum terms shown to the approver callback for one ask. */
export interface QuorumRequest {
  required: number;
  eligibleApprovers: string[];
  /** The eligible approver this ask is addressed to. */
  approver: string;
  windowMs: number;
  /** ISO time the window closes; later verdicts are ignored. */
  expiresAt: string;
}

/** One approver decision received during a quorum, as audited. */
export interface QuorumDecisionAudit {
  approver: string;
  approved: boolean;
  reason?: string;
  decidedAt: string;
  /** True when this decision counted toward the quorum. */
  counted: boolean;
  /** True when the same normalized identity had already decided. */
  duplicate?: boolean;
  /** True when the identity is outside the eligible pool. */
  ineligible?: boolean;
}

/** Quorum accounting recorded on the approval audit record. */
export interface QuorumAudit {
  required: number;
  eligibleApprovers: string[];
  windowMs: number;
  /** Distinct eligible approvals counted when the verdict settled. */
  approvalsCounted: number;
  /** Every decision received before the verdict settled, in arrival order. */
  decisions: QuorumDecisionAudit[];
  /** True when a retry attempt reused the first attempt's grant. */
  grantReused?: boolean;
}

/**
 * What the approver is shown. Argument values are deliberately not
 * included: the approver decides from the tool, its capabilities,
 * and the canonical-args hash (the same hash the audit log stores),
 * so approval UIs never become a side channel for argument values.
 * Callers that need the human to see arguments can close over them
 * in their own approver implementation.
 */
export interface ApprovalRequest {
  tool: string;
  argsHash: string;
  capabilities: ToolCapability[];
  sessionId?: string;
  /** Caller-declared principal identity, when one was supplied. */
  principal?: string;
  requestedAt: string;
  /**
   * Pinned manifest fingerprint of the tool, so the approver knows
   * exactly which approved manifest (description, schema,
   * capabilities) this call runs under.
   */
  manifestFingerprint?: string;
  /**
   * Present only on a manifest re-approval ask
   * (`reapproveToolManifest`): the pinned vs presented fingerprints
   * and which fields drifted. `argsHash` then carries the presented
   * fingerprint and `capabilities` the presented tool's. The new
   * description/schema text is deliberately not included; review it
   * in your own surface before approving.
   */
  manifestDrift?: ManifestDrift;
  /**
   * Present on quorum asks: the callback is invoked once per
   * eligible approver (concurrently), each ask naming who it is
   * addressed to. Argument values stay out, exactly as in the
   * single-approver flow.
   */
  quorum?: QuorumRequest;
}

/** Approver verdict: a bare boolean, or a named decision with a reason. */
export type ApprovalDecision =
  | boolean
  | { approved: boolean; approver?: string; reason?: string };

/**
 * Injected human-approval callback. There is no built-in approval UI:
 * wire this to your own review queue, chat prompt, or ticket system.
 * Returning false, throwing, returning a malformed verdict, or not
 * answering within `approvalTimeoutMs` all fail closed: the handler
 * does not run.
 */
export type Approver = (
  request: ApprovalRequest,
) => Promise<ApprovalDecision> | ApprovalDecision;

/** Approval outcome recorded on the audit entry and the result. */
export interface ApprovalAudit {
  /** Effective policy action for the call. */
  action: CapabilityAction;
  outcome: "approved" | "denied" | "timeout" | "unavailable" | "error" | "vetoed";
  capabilities: ToolCapability[];
  argsHash: string;
  approver?: string;
  reason?: string;
  decidedAt: string;
  /** Quorum accounting, present when a quorum policy governed the ask. */
  quorum?: QuorumAudit;
}

export interface ToolDefinition {
  name: string;
  description: string;
  inputSchema: Schema;
  /** Per-tool timeout override in milliseconds. */
  timeoutMs?: number;
  /** Per-tool output byte cap override. */
  maxOutputBytes?: number;
  /**
   * Declared cost of one execution in session-budget cost units.
   * Defaults to 1 when omitted; 0 marks a free tool. This is a
   * declarative estimate for budgeting, not real billing.
   */
  costUnits?: number;
  /**
   * Declared capabilities (read / write / network / destructive).
   * Omit only for tools that should be treated as destructive.
   */
  capabilities?: ToolCapability[];
  /**
   * Secret-redaction mode for this tool's output, error messages,
   * and audit text. Defaults to the sandbox mode (`strict` unless
   * configured otherwise). `"off"` must be declared explicitly and
   * is recorded on every audit entry for the tool.
   */
  redaction?: RedactionMode;
  /**
   * Untrusted-output quarantine policy. Declare
   * `{ trust: "untrusted", mode: "wrap" | "strip" | "block" }`
   * for tools returning third-party content (web, email, retrieved
   * documents): output is scanned for prompt-injection shapes and
   * fenced as data, stripped of flagged spans, or withheld.
   * Overrides the sandbox default; `{ trust: "trusted" }` opts a
   * tool out of a sandbox-wide untrusted default, visibly in the
   * audit log. Normalized at registration; `listTools()` reports
   * the effective policy. See `quarantine.ts`.
   */
  outputQuarantine?: OutputQuarantinePolicy;
  /**
   * PII egress policy for this tool's arguments: `block`, `mask`,
   * or `audit` personal data (email, phone, payment card, IBAN,
   * SSN) found in argument strings, with `allow` naming categories
   * this tool legitimately receives. Overrides the sandbox
   * default; `false` opts this tool out of a sandbox-wide policy,
   * recorded as mode `off` in the audit log. Normalized at
   * registration; `listTools()` reports the effective policy.
   * See `pii.ts`.
   */
  piiEgress?: PiiEgressPolicy | false;
  /**
   * The tool author declares that re-running the handler with the
   * same arguments is safe. Required for a retry policy with
   * `maxAttempts > 1`; registration refuses retry without it.
   */
  idempotent?: boolean;
  /**
   * Per-tool retry backoff and/or circuit breaker. Omit for the
   * default: exactly one attempt, no breaker. Normalized (defaults
   * resolved) at registration; `listTools()` reports the result.
   */
  resilience?: ResiliencePolicy;
  /**
   * Per-tool token-bucket rate limit (burst `capacity`, continuous
   * `refillPerSecond`), shared by every caller. Overrides the
   * sandbox `rateLimit.perTool` default; `false` opts this tool out
   * of that default. Normalized at registration; `listTools()`
   * reports the effective policy. Not part of the manifest pin:
   * retuning it via `refreshTool` resets the bucket.
   */
  rateLimit?: import("./ratelimit.js").RateLimitPolicy | false;
  /**
   * Declared unit price in integer micro-units: a fixed
   * `perCallMicroUnits` or `perByteMicroUnits` per delivered
   * byte. Admitted executions are charged to the spend ledger
   * (see `costLedger()` / `spendReport()`); gate denials charge
   * nothing. Normalized at registration; `listTools()` reports
   * the result. Not part of the manifest pin: retuning it via
   * `refreshTool` reprices future calls, never past entries.
   */
  price?: ToolPrice;
  handler: ToolHandler;
}

/** Which session-budget dimension a denial was charged to. */
export type BudgetDimension = "calls" | "outputBytes" | "costUnits";

/**
 * Per-session quotas. At least one dimension must be set. A call that
 * lands exactly on a limit is allowed; the next call over it is denied
 * before its handler runs.
 */
export interface SessionBudget {
  /** Maximum number of executed calls in the session. */
  maxCalls?: number;
  /**
   * Maximum cumulative delivered output bytes in the session. Enforced
   * as a hard cap: a call's effective output cap is tightened to the
   * remaining allowance, so cumulative delivered bytes never exceed it.
   */
  maxOutputBytes?: number;
  /** Maximum cumulative cost units (sum of tool `costUnits`). */
  maxCostUnits?: number;
}

/** Point-in-time session usage and remaining quota. */
export interface BudgetSnapshot {
  sessionId: string;
  usedCalls: number;
  usedOutputBytes: number;
  usedCostUnits: number;
  remainingCalls?: number;
  remainingOutputBytes?: number;
  remainingCostUnits?: number;
}

/** Budget accounting recorded on an audit entry for session calls. */
export interface BudgetAudit {
  chargedCalls: number;
  chargedOutputBytes: number;
  chargedCostUnits: number;
  usedCalls: number;
  usedOutputBytes: number;
  usedCostUnits: number;
  remainingCalls?: number;
  remainingOutputBytes?: number;
  remainingCostUnits?: number;
  /** Set when this entry is a BUDGET_EXHAUSTED denial. */
  exhaustedDimension?: BudgetDimension;
}

export interface SandboxOptions {
  defaultTimeoutMs?: number;
  defaultMaxOutputBytes?: number;
  maxConcurrent?: number;
  auditCapacity?: number;
  /** Injectable clock (milliseconds since epoch) for deterministic tests. */
  now?: () => number;
  /** Budget applied by `openSession` when no explicit budget is given. */
  sessionBudget?: SessionBudget;
  /**
   * Capability policy. Setting this (or `approver`) enables the
   * capability gate; with neither set, calls run as before and
   * capabilities are only reported, not enforced.
   */
  capabilityPolicy?: CapabilityPolicy;
  /** Human-approval callback for requireApproval calls. */
  approver?: Approver;
  /** How long to wait for approval before failing closed. Default 30s. */
  approvalTimeoutMs?: number;
  /**
   * Default secret-redaction mode. `strict` (the default) scrubs
   * credential shapes and high-entropy tokens from tool output,
   * error messages, and audit free text before they reach the
   * model or the log. Per-tool `redaction` overrides this.
   */
  redaction?: RedactionMode;
  /**
   * Default untrusted-output quarantine policy for every tool.
   * A tool's own `outputQuarantine` overrides it. Omit for no
   * quarantine (trusted output, unchanged behavior).
   */
  outputQuarantine?: OutputQuarantinePolicy;
  /**
   * Default PII egress policy for every tool's arguments. A tool's
   * own `piiEgress` overrides it; `piiEgress: false` on a tool
   * opts that tool out. Omit for no egress guard, as before.
   */
  piiEgress?: PiiEgressPolicy;
  /** Injectable backoff sleep for deterministic tests. */
  sleep?: (ms: number) => Promise<void>;
  /** Injectable randomness in [0, 1] for retry jitter. */
  random?: () => number;
  /**
   * Token-bucket rate limits: `perTool` is the default bucket for
   * every tool (a tool's own `rateLimit` overrides, `false` opts
   * out), `perPrincipal` is one bucket per caller principal across
   * all tools. Omit for no rate limiting, as before.
   */
  rateLimit?: SandboxRateLimitPolicy;
  /**
   * Per-principal money ceilings for priced tools: maximum
   * micro-units per UTC day and/or per session. A priced call
   * whose worst-case charge would cross a ceiling denies with
   * `COST_BUDGET_EXHAUSTED`; with no principal identity a priced
   * call fails closed with `PRINCIPAL_REQUIRED`. Omit for ledger
   * accounting without ceilings.
   */
  costBudget?: CostBudgetPolicy;
}

export interface ExecuteOptions {
  timeoutMs?: number;
  maxOutputBytes?: number;
  /** Run inside a session opened with `openSession`; quotas apply. */
  sessionId?: string;
  /**
   * Caller-declared principal identity (user, agent, tenant) keying
   * the per-principal rate-limit bucket and shown to the approver
   * and handler. Not authenticated by the sandbox. Falls back to
   * `sessionId` for rate limiting when omitted; a malformed value
   * (blank, over-long, control characters) denies fail-closed.
   */
  principal?: string;
  /**
   * Delegation grant id (`createDelegationRoot` / `delegate`)
   * this call runs under. The call must sit inside the grant's
   * narrowed authority — tool subset, argument constraints,
   * budget share, expiry — or it denies by name before approval,
   * rate limiting, and cost. A declared `principal` must match
   * the grant's principal; with none declared, the grant's
   * principal attributes the call (rate limit, cost, approver,
   * handler). Omit for an undelegated call, as before.
   */
  delegationId?: string;
  /**
   * Caller cancellation. Aborting forwards to the handler's
   * `ctx.signal`, closes a streaming handler's iterator, and ends
   * the call with `CANCELLED` (bytes already delivered stay
   * delivered and charged). An already-aborted signal fails the
   * call before the handler runs and charges nothing.
   */
  signal?: AbortSignal;
  /**
   * Incremental delivery for streaming handlers: called with each
   * post-redaction slice as it clears the holdback, in order.
   * Awaited, so a slow consumer applies backpressure (the per-call
   * timeout still applies). Throwing stops the stream with
   * `STREAM_CONSUMER_ERROR`. With a retry policy, slices are
   * delivered per attempt, so a retried stream can re-deliver.
   * An untrusted-quarantine tool's stream is buffered instead:
   * no slices are delivered, and the quarantined text arrives
   * only in the result `output` (or as one chunk via
   * `executeStream`).
   */
  onChunk?: (chunk: StreamChunk) => void | Promise<void>;
}

export interface AuditEntry {
  seq: number;
  timestamp: string;
  tool: string;
  argsHash: string;
  decision: Decision;
  durationMs: number;
  truncated: boolean;
  outputBytes: number;
  errorCode?: string;
  /** Present when the call ran inside a session. */
  sessionId?: string;
  /** Budget charges and post-call quota snapshot for session calls. */
  budget?: BudgetAudit;
  /** Effective capabilities, present when the capability gate is enabled. */
  capabilities?: ToolCapability[];
  /** Approval record, present when policy denied or required approval. */
  approval?: ApprovalAudit;
  /** Redaction mode and counts for this call; never the values. */
  redactions: RedactionSummary;
  /** Quarantine verdict and counts, present when a policy applies. */
  quarantine?: QuarantineSummary;
  /** PII egress verdict, paths, and counts; never the values. */
  pii?: PiiEgressSummary;
  /** Attempt record, present when the tool declares resilience. */
  resilience?: ResilienceAudit;
  /** Streaming accounting, present when the handler streamed. */
  stream?: StreamAudit;
  /** Manifest pin state, present for registered tools. */
  manifest?: ManifestAudit;
  /** Rate-limit accounting, present when a policy applies to the call. */
  rateLimit?: RateLimitAudit;
  /** Cost accounting, present when the tool declares a price. */
  cost?: CostAudit;
  /** Delegation accounting, present when the call carried a grant id. */
  delegation?: DelegationAudit;
}

export interface ExecutionResult {
  ok: boolean;
  tool: string;
  decision: Decision;
  /** Serialized tool output (possibly truncated). Present when decision is "allow". */
  output?: string;
  truncated: boolean;
  /** Byte length of the full serialized output before truncation. */
  outputBytes: number;
  errorCode?: string;
  errorMessage?: string;
  validationIssues?: ValidationIssue[];
  durationMs: number;
  auditSeq: number;
  /** Present when the call ran inside a session. */
  sessionId?: string;
  /** Post-call budget snapshot for session calls. */
  budget?: BudgetSnapshot;
  /** Which dimension ran out, when errorCode is BUDGET_EXHAUSTED. */
  budgetDimension?: BudgetDimension;
  /** Effective capabilities, present when the capability gate is enabled. */
  capabilities?: ToolCapability[];
  /** Approval record, present when policy denied or required approval. */
  approval?: ApprovalAudit;
  /** Redaction mode and counts for this call; never the values. */
  redactions: RedactionSummary;
  /**
   * Untrusted-output quarantine accounting, present when a policy
   * applies to the tool. `blocked` verdicts deny with
   * `OUTPUT_QUARANTINED` and deliver only a placeholder.
   */
  quarantine?: QuarantineSummary;
  /**
   * PII egress accounting, present when a policy applies to the
   * tool. `blocked` verdicts deny with `PII_EGRESS_BLOCKED`
   * before delegation, approval, or execution; `masked` means
   * the handler received placeholder-substituted arguments.
   */
  pii?: PiiEgressSummary;
  /**
   * Retry/circuit summary, present when the tool declares
   * resilience. `auditSeq` names the final attempt's audit entry;
   * earlier attempts have their own entries.
   */
  resilience?: ResilienceReport;
  /**
   * Streaming accounting, present when the handler returned an
   * `AsyncIterable<string>`. `output` holds the delivered text
   * (the full stream on success, the delivered prefix on cutoff)
   * and `outputBytes` the delivered byte count.
   */
  stream?: StreamAudit;
  /** Manifest pin state, present for registered tools. */
  manifest?: ManifestAudit;
  /**
   * Rate-limit accounting, present when a policy applies to the
   * call. On a `RATE_LIMITED` denial it names the governing
   * dimension (`limitedBy`) and the exact `retryAfterMs`.
   */
  rateLimit?: RateLimitAudit;
  /**
   * Cost accounting, present when the tool declares a price.
   * `charged` with the settled `amountMicroUnits` on admitted
   * executions; on a `COST_BUDGET_EXHAUSTED` denial it names the
   * governing window (`exhaustedWindow`) and the principal's
   * spend against the limit.
   */
  cost?: CostAudit;
  /**
   * Delegation accounting, present when the call carried a
   * `delegationId`: the root-to-leaf chain, whether the budget
   * share was charged, and the leaf grant's remaining share.
   * Delegation denials name their code (`DELEGATION_*`).
   */
  delegation?: DelegationAudit;
}


/** One call in a dry-run batch for `plan()`. */
export interface PlanCall {
  tool: string;
  args: unknown;
  /** Session to preview against; overrides the batch-level session. */
  sessionId?: string;
  /** Principal to preview rate limits against; overrides the batch-level one. */
  principal?: string;
  /** Per-call output byte cap override, as in `execute`. */
  maxOutputBytes?: number;
}

export interface PlanOptions {
  /** Default session for calls that do not name their own. */
  sessionId?: string;
  /** Default principal for calls that do not name their own. */
  principal?: string;
}

/**
 * Dry-run verdict for one call. `needs-approval` means policy would
 * hold the call for the approver; the approver is never consulted
 * during planning, so approval itself is not predicted.
 */
export type PlanVerdict = "allow" | "deny" | "needs-approval";

/** What executing a planned call would charge, if it runs. */
export interface EstimatedBudget {
  /** 1 for a call that would execute, 0 for a denial. */
  calls: number;
  /** Declared `costUnits` for a call that would execute, else 0. */
  costUnits: number;
  /**
   * Worst-case delivered bytes: the effective output cap after
   * tightening to the session's remaining byte allowance. Actual
   * delivered bytes can only be at or under this.
   */
  outputBytesCap: number;
}

export interface PlanEntry {
  index: number;
  tool: string;
  argsHash: string;
  verdict: PlanVerdict;
  /** Human-readable verdict reason (secret-scrubbed like errors). */
  reason: string;
  errorCode?: string;
  validationIssues?: ValidationIssue[];
  /** Effective capabilities, present when the capability gate is enabled. */
  capabilities?: ToolCapability[];
  /** True when policy would require approval before execution. */
  needsApproval: boolean;
  /** For needs-approval calls: whether an approver is configured. */
  approvalAvailable?: boolean;
  /** Quorum terms that would govern execution, when a quorum applies. */
  approvalQuorum?: { required: number; eligibleApprovers: string[]; windowMs: number };
  sessionId?: string;
  /** Which dimension ran out, when errorCode is BUDGET_EXHAUSTED. */
  budgetDimension?: BudgetDimension;
  estimated: EstimatedBudget;
  /**
   * Projected session snapshot after this call, assuming every
   * earlier planned call in the session executes (and approvals are
   * granted) and delivers its full output cap. Session calls only.
   */
  projectedBudget?: BudgetSnapshot;
  /** Sequence number in the plan audit log (not the execution log). */
  auditSeq: number;
  /** Breaker snapshot at plan time, when the tool has a circuit breaker. */
  circuit?: CircuitSnapshot;
  /** Manifest pin state, present for registered tools. */
  manifest?: ManifestAudit;
  /**
   * Simulated rate-limit accounting, present when a policy applies.
   * `charged` means the simulated bucket spent a token for this
   * planned call; a `RATE_LIMITED` denial names `limitedBy` and
   * `retryAfterMs`. Real buckets are never touched by planning.
   */
  rateLimit?: RateLimitAudit;
  /**
   * Simulated cost accounting, present when the tool declares a
   * price. `amountMicroUnits` is the worst-case charge (per-byte
   * prices at the full output cap); a `COST_BUDGET_EXHAUSTED`
   * denial names the governing window. The real ledger is never
   * touched by planning.
   */
  cost?: CostAudit;
  /** PII egress preview, present when a policy applies. */
  pii?: PiiEgressSummary;
}

export interface PlanResult {
  entries: PlanEntry[];
  summary: {
    total: number;
    allow: number;
    deny: number;
    needsApproval: number;
    estimatedCalls: number;
    estimatedCostUnits: number;
    estimatedOutputBytesCap: number;
  };
  /**
   * Projected end-of-batch snapshot per session touched, under the
   * same assumptions as `PlanEntry.projectedBudget`. Real session
   * counters are never changed by planning.
   */
  sessions: BudgetSnapshot[];
  /**
   * Concurrency at plan time. Planning assumes sequential execution,
   * so saturation is reported, not folded into per-call verdicts:
   * a saturated sandbox would deny a call executed right now with
   * CONCURRENCY_LIMIT even if its plan verdict is allow.
   */
  concurrency: { active: number; maxConcurrent: number; saturated: boolean };
  plannedAt: string;
}

/**
 * Plan audit entry: same shape discipline as `AuditEntry` (args hash,
 * never values) but `kind: "plan"` and a separate sequence, so a
 * dry run can never be mistaken for an execution in the logs.
 */
export interface PlanAuditEntry {
  seq: number;
  kind: "plan";
  timestamp: string;
  tool: string;
  argsHash: string;
  verdict: PlanVerdict;
  errorCode?: string;
  sessionId?: string;
  capabilities?: ToolCapability[];
  estimated: EstimatedBudget;
  redactions: RedactionSummary;
  /** Breaker snapshot at plan time, when the tool has a circuit breaker. */
  circuit?: CircuitSnapshot;
  /** Manifest pin state, present for registered tools. */
  manifest?: ManifestAudit;
  /** Simulated rate-limit accounting, present when a policy applies. */
  rateLimit?: RateLimitAudit;
  /** Simulated cost accounting, present when the tool declares a price. */
  cost?: CostAudit;
  /** PII egress preview, present when a policy applies. */
  pii?: PiiEgressSummary;
}

export class ToolError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.name = "ToolError";
    this.code = code;
  }
}

/** Canonical JSON: object keys sorted recursively, so equal args hash equally. */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value) ?? "null";
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item)).join(",")}]`;
  }
  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, v]) => v !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${canonicalJson(v)}`).join(",")}}`;
}

export function hashArgs(args: unknown): string {
  let text: string;
  try {
    text = canonicalJson(args);
  } catch {
    text = String(args);
  }
  return createHash("sha256").update(text, "utf8").digest("hex");
}

const TIMEOUT_MARKER = Symbol("sandbox-timeout");
const CANCELLED_MARKER = Symbol("sandbox-cancelled");

/** Unterminated PEM blocks are held whole up to this many characters. */
const STREAM_PEM_HOLD_CAP_CHARS = 16_384;

function isAsyncIterable(value: unknown): value is AsyncIterable<unknown> {
  return (
    value !== null &&
    (typeof value === "object" || typeof value === "function") &&
    typeof (value as AsyncIterable<unknown>)[Symbol.asyncIterator] === "function"
  );
}

/** Longest prefix of `text` fitting `maxBytes` UTF-8 bytes, never splitting a code point. */
function truncateToBytes(text: string, maxBytes: number): string {
  if (Buffer.byteLength(text, "utf8") <= maxBytes) return text;
  let bytes = Buffer.from(text, "utf8").subarray(0, maxBytes);
  const decoder = new TextDecoder("utf-8", { fatal: true });
  while (bytes.length > 0) {
    try {
      return decoder.decode(bytes);
    } catch {
      bytes = bytes.subarray(0, bytes.length - 1);
    }
  }
  return "";
}

const STREAM_TOKEN_SUFFIX = /[A-Za-z0-9][A-Za-z0-9._~+/=-]*$/;
const STREAM_KEYWORD_SUFFIX =
  /\b(?:bearer\s+[A-Za-z0-9._~+/=-]*|bearer\s*|(?:api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|secret|password|passwd)\b"?\s*(?:[:=]\s*"?[^\s",}\]]*)?)$/i;
const STREAM_DASH_SUFFIX = /-{2,}[A-Za-z0-9 ]*$/;

/**
 * Start index of the trailing risky suffix of `pending`: text a later
 * chunk could complete into a credential shape. Everything before it
 * is safe to redact and deliver now; the suffix stays raw in the
 * holdback so the completed shape is scrubbed whole (redacting a
 * partial `sk-…` early would placeholder the head and leak the tail
 * fragment when it arrives). `pem` marks an unterminated PEM block,
 * held whole up to a larger cap than the general window.
 */
function streamHoldFrom(pending: string): { holdFrom: number; pem: boolean } {
  let holdFrom = pending.length;
  let pem = false;
  const pemStart = pending.lastIndexOf("-----BEGIN");
  if (pemStart >= 0) {
    const rest = pending.slice(pemStart);
    if (
      /PRIVATE KEY-----/.test(rest) &&
      !/-----END [A-Z0-9 ]*PRIVATE KEY-----/.test(rest)
    ) {
      holdFrom = pemStart;
      pem = true;
    }
  }
  for (const pattern of [STREAM_TOKEN_SUFFIX, STREAM_KEYWORD_SUFFIX, STREAM_DASH_SUFFIX]) {
    const match = pattern.exec(pending);
    if (match !== null) holdFrom = Math.min(holdFrom, match.index);
  }
  return { holdFrom, pem };
}

/**
 * Close a stream iterator, bounded: a generator stuck in an await
 * that ignores the abort signal must not hang the verdict, so the
 * `return()` call is raced against a short grace period. The call
 * itself is always made; cleanup inside the handler may land later.
 */
async function closeStreamIterator(iterator: AsyncIterator<unknown>): Promise<void> {
  if (typeof iterator.return !== "function") return;
  try {
    await Promise.race([
      Promise.resolve().then(() => iterator.return?.()),
      new Promise<void>((resolve) => setTimeout(resolve, 250)),
    ]);
  } catch {
    // Handler cleanup errors do not change the stream verdict.
  }
}

/** Tolerance so fractional cost units do not drift over a limit on float error. */
const COST_EPSILON = 1e-9;

interface SessionState {
  budget: SessionBudget;
  usedCalls: number;
  usedOutputBytes: number;
  usedCostUnits: number;
  /** Bytes reserved by in-flight calls; settled to actual delivered bytes on completion. */
  reservedOutputBytes: number;
}

function validateSessionBudget(budget: SessionBudget): SessionBudget {
  if (budget === null || typeof budget !== "object" || Array.isArray(budget)) {
    throw new ToolError("INVALID_BUDGET", "session budget must be an object");
  }
  const allowed = new Set(["maxCalls", "maxOutputBytes", "maxCostUnits"]);
  for (const key of Object.keys(budget)) {
    if (!allowed.has(key)) {
      throw new ToolError("INVALID_BUDGET", `unknown session budget field "${key}"`);
    }
  }
  const { maxCalls, maxOutputBytes, maxCostUnits } = budget;
  if (maxCalls === undefined && maxOutputBytes === undefined && maxCostUnits === undefined) {
    throw new ToolError("INVALID_BUDGET", "session budget must set at least one limit");
  }
  if (maxCalls !== undefined && (!Number.isInteger(maxCalls) || maxCalls < 0)) {
    throw new ToolError("INVALID_BUDGET", "maxCalls must be a non-negative integer");
  }
  if (maxOutputBytes !== undefined && (!Number.isInteger(maxOutputBytes) || maxOutputBytes < 0)) {
    throw new ToolError("INVALID_BUDGET", "maxOutputBytes must be a non-negative integer");
  }
  if (maxCostUnits !== undefined && (!Number.isFinite(maxCostUnits) || maxCostUnits < 0)) {
    throw new ToolError("INVALID_BUDGET", "maxCostUnits must be a finite non-negative number");
  }
  return {
    ...(maxCalls !== undefined ? { maxCalls } : {}),
    ...(maxOutputBytes !== undefined ? { maxOutputBytes } : {}),
    ...(maxCostUnits !== undefined ? { maxCostUnits } : {}),
  };
}

function validateSessionId(sessionId: unknown): string {
  if (typeof sessionId !== "string" || sessionId.length === 0) {
    throw new ToolError("INVALID_SESSION", "sessionId must be a non-empty string");
  }
  return sessionId;
}

const CAPABILITIES: readonly ToolCapability[] = CAPABILITY_ORDER;
const CAPABILITY_ACTIONS: readonly CapabilityAction[] = ["allow", "deny", "requireApproval"];
const ACTION_STRICTNESS: Record<CapabilityAction, number> = {
  allow: 0,
  requireApproval: 1,
  deny: 2,
};
const DEFAULT_CAPABILITY_ACTIONS: Record<ToolCapability, CapabilityAction> = {
  read: "allow",
  write: "requireApproval",
  network: "requireApproval",
  destructive: "requireApproval",
};

/** Identity key for eligibility/counting: case and spacing never split one person. */
function normalizeApproverIdentity(identity: string): string {
  return identity.trim().replace(/\s+/g, " ").toLowerCase();
}

const MAX_QUORUM_APPROVERS = 32;

function validateQuorumPolicy(policy: QuorumPolicy, where: string): QuorumPolicy {
  if (policy === null || typeof policy !== "object" || Array.isArray(policy)) {
    throw new ToolError("INVALID_POLICY", `${where} quorum must be an object`);
  }
  for (const key of Object.keys(policy)) {
    if (key !== "required" && key !== "approvers" && key !== "windowMs") {
      throw new ToolError("INVALID_POLICY", `unknown ${where} quorum field "${key}"`);
    }
  }
  if (!Array.isArray(policy.approvers) || policy.approvers.length === 0) {
    throw new ToolError("INVALID_POLICY", `${where} quorum approvers must be a non-empty array`);
  }
  if (policy.approvers.length > MAX_QUORUM_APPROVERS) {
    throw new ToolError(
      "INVALID_POLICY",
      `${where} quorum approvers must list at most ${MAX_QUORUM_APPROVERS} identities`,
    );
  }
  const seen = new Set<string>();
  const approvers: string[] = [];
  for (const approver of policy.approvers) {
    if (typeof approver !== "string" || approver.trim().length === 0) {
      throw new ToolError("INVALID_POLICY", `${where} quorum approvers must be non-empty strings`);
    }
    const key = normalizeApproverIdentity(approver);
    if (seen.has(key)) {
      throw new ToolError(
        "INVALID_POLICY",
        `${where} quorum approvers list "${approver.trim()}" more than once (after normalization)`,
      );
    }
    seen.add(key);
    approvers.push(approver.trim());
  }
  if (!Number.isInteger(policy.required) || policy.required < 1) {
    throw new ToolError("INVALID_POLICY", `${where} quorum required must be an integer >= 1`);
  }
  if (policy.required > approvers.length) {
    throw new ToolError(
      "INVALID_POLICY",
      `${where} quorum required (${policy.required}) exceeds eligible approvers (${approvers.length})`,
    );
  }
  if (
    policy.windowMs !== undefined &&
    (!Number.isFinite(policy.windowMs) || policy.windowMs <= 0)
  ) {
    throw new ToolError("INVALID_POLICY", `${where} quorum windowMs must be a finite number > 0`);
  }
  return {
    required: policy.required,
    approvers,
    ...(policy.windowMs !== undefined ? { windowMs: policy.windowMs } : {}),
  };
}

function validateCapabilityPolicy(policy: CapabilityPolicy): CapabilityPolicy {
  if (policy === null || typeof policy !== "object" || Array.isArray(policy)) {
    throw new ToolError("INVALID_POLICY", "capabilityPolicy must be an object");
  }
  for (const key of Object.keys(policy)) {
    if (key !== "capabilities" && key !== "tools" && key !== "quorum") {
      throw new ToolError("INVALID_POLICY", `unknown capabilityPolicy field "${key}"`);
    }
  }
  const capabilities: Partial<Record<ToolCapability, CapabilityAction>> = {};
  if (policy.capabilities !== undefined) {
    if (
      policy.capabilities === null ||
      typeof policy.capabilities !== "object" ||
      Array.isArray(policy.capabilities)
    ) {
      throw new ToolError("INVALID_POLICY", "capabilityPolicy.capabilities must be an object");
    }
    for (const [capability, action] of Object.entries(policy.capabilities)) {
      if (!CAPABILITIES.includes(capability as ToolCapability)) {
        throw new ToolError("INVALID_POLICY", `unknown capability "${capability}" in policy`);
      }
      if (!CAPABILITY_ACTIONS.includes(action as CapabilityAction)) {
        throw new ToolError(
          "INVALID_POLICY",
          `capability "${capability}" action must be allow, deny, or requireApproval`,
        );
      }
      capabilities[capability as ToolCapability] = action as CapabilityAction;
    }
  }
  const tools: Record<string, CapabilityAction> = {};
  if (policy.tools !== undefined) {
    if (policy.tools === null || typeof policy.tools !== "object" || Array.isArray(policy.tools)) {
      throw new ToolError("INVALID_POLICY", "capabilityPolicy.tools must be an object");
    }
    for (const [toolName, action] of Object.entries(policy.tools)) {
      if (toolName.length === 0) {
        throw new ToolError("INVALID_POLICY", "capabilityPolicy.tools keys must be non-empty");
      }
      if (!CAPABILITY_ACTIONS.includes(action as CapabilityAction)) {
        throw new ToolError(
          "INVALID_POLICY",
          `tool "${toolName}" action must be allow, deny, or requireApproval`,
        );
      }
      tools[toolName] = action as CapabilityAction;
    }
  }
  let quorum: CapabilityPolicy["quorum"];
  if (policy.quorum !== undefined) {
    if (
      policy.quorum === null ||
      typeof policy.quorum !== "object" ||
      Array.isArray(policy.quorum)
    ) {
      throw new ToolError("INVALID_POLICY", "capabilityPolicy.quorum must be an object");
    }
    for (const key of Object.keys(policy.quorum)) {
      if (key !== "capabilities" && key !== "tools") {
        throw new ToolError("INVALID_POLICY", `unknown capabilityPolicy.quorum field "${key}"`);
      }
    }
    const quorumCapabilities: Partial<Record<ToolCapability, QuorumPolicy>> = {};
    if (policy.quorum.capabilities !== undefined) {
      if (
        policy.quorum.capabilities === null ||
        typeof policy.quorum.capabilities !== "object" ||
        Array.isArray(policy.quorum.capabilities)
      ) {
        throw new ToolError(
          "INVALID_POLICY",
          "capabilityPolicy.quorum.capabilities must be an object",
        );
      }
      for (const [capability, entry] of Object.entries(policy.quorum.capabilities)) {
        if (!CAPABILITIES.includes(capability as ToolCapability)) {
          throw new ToolError(
            "INVALID_POLICY",
            `unknown capability "${capability}" in quorum policy`,
          );
        }
        quorumCapabilities[capability as ToolCapability] = validateQuorumPolicy(
          entry as QuorumPolicy,
          `capability "${capability}"`,
        );
      }
    }
    const quorumTools: Record<string, QuorumPolicy> = {};
    if (policy.quorum.tools !== undefined) {
      if (
        policy.quorum.tools === null ||
        typeof policy.quorum.tools !== "object" ||
        Array.isArray(policy.quorum.tools)
      ) {
        throw new ToolError("INVALID_POLICY", "capabilityPolicy.quorum.tools must be an object");
      }
      for (const [toolName, entry] of Object.entries(policy.quorum.tools)) {
        if (toolName.length === 0) {
          throw new ToolError(
            "INVALID_POLICY",
            "capabilityPolicy.quorum.tools keys must be non-empty",
          );
        }
        quorumTools[toolName] = validateQuorumPolicy(entry as QuorumPolicy, `tool "${toolName}"`);
      }
    }
    quorum = { capabilities: quorumCapabilities, tools: quorumTools };
  }
  return { capabilities, tools, ...(quorum !== undefined ? { quorum } : {}) };
}

/** Deep copy of an approval audit record (quorum decisions included). */
function copyApprovalAudit(approval: ApprovalAudit): ApprovalAudit {
  return {
    ...approval,
    capabilities: [...approval.capabilities],
    ...(approval.quorum !== undefined
      ? {
          quorum: {
            ...approval.quorum,
            eligibleApprovers: [...approval.quorum.eligibleApprovers],
            decisions: approval.quorum.decisions.map((decision) => ({ ...decision })),
          },
        }
      : {}),
  };
}

/** Deep copy of a manifest audit record. */
function copyManifestAudit(manifest: ManifestAudit): ManifestAudit {
  return {
    ...manifest,
    ...(manifest.changedFields !== undefined
      ? { changedFields: [...manifest.changedFields] }
      : {}),
  };
}

/** Internal manifest pin state for one registered tool. */
interface ManifestState {
  pinned: ToolManifest;
  pinnedFingerprint: string;
  pinnedFields: Record<ManifestField, string>;
  pinnedAt: string;
  /** Parked drifted presentation; present only while drifted. */
  pending?:
    | {
        tool: ToolDefinition;
        manifest: ToolManifest;
        fingerprint: ToolManifestFingerprint;
        changedFields: ManifestField[];
      }
    | undefined;
  history: ManifestHistoryEvent[];
}

/**
 * Cost context threaded into `finish`: the audit record to
 * attach, the worst-case reservation to release, and — for
 * admitted executions of priced tools — the ledger charge to
 * settle against the audit entry `finish` writes. Denials carry
 * the audit record only: no reservation, no ledger entry.
 */
interface CostFinishCtx {
  audit: CostAudit;
  sessionId?: string;
  reservation?: CostReservation;
  ledger?: {
    principal?: string;
    sessionId?: string;
    priceBasis: PriceBasis;
    unitMicroUnits: number;
    deliveredBytes?: number;
    amountMicroUnits: number;
  };
}

interface DelegationFinishCtx {
  audit: DelegationAudit;
  /** Budget-share reservation to settle into used counters. */
  reservation?: DelegationReservation;
}

export class ToolCallSandbox {
  private readonly tools = new Map<string, ToolDefinition>();
  private readonly manifests = new Map<string, ManifestState>();
  private readonly reapprovalsInFlight = new Set<string>();
  private readonly sessions = new Map<string, SessionState>();
  private readonly audit: AuditEntry[] = [];
  private readonly planAudit: PlanAuditEntry[] = [];
  private seq = 0;
  private planSeq = 0;
  private active = 0;

  private readonly defaultTimeoutMs: number;
  private readonly defaultMaxOutputBytes: number;
  private readonly maxConcurrent: number;
  private readonly auditCapacity: number;
  private readonly now: () => number;
  private readonly defaultSessionBudget?: SessionBudget;
  private readonly capabilityPolicy?: CapabilityPolicy;
  private readonly approver: Approver | undefined;
  private readonly approvalTimeoutMs: number;
  private readonly redactionMode: RedactionMode;
  private readonly outputQuarantinePolicy: NormalizedOutputQuarantinePolicy | undefined;
  private readonly piiEgressPolicy: NormalizedPiiEgressPolicy | undefined;
  private readonly breakers = new Map<string, CircuitBreaker>();
  private readonly rateLimitPolicy: NormalizedSandboxRateLimitPolicy | undefined;
  private readonly toolBuckets = new Map<string, TokenBucket>();
  private readonly principalBuckets = new Map<string, TokenBucket>();
  private readonly toolRateStats = new Map<string, { admitted: number; rejected: number }>();
  private readonly costBudgetPolicy: NormalizedCostBudgetPolicy | undefined;
  private readonly accountant = new CostAccountant();
  private readonly delegations: DelegationRegistry;
  private readonly sleepFn: (ms: number) => Promise<void>;
  private readonly randomFn: () => number;

  constructor(options: SandboxOptions = {}) {
    this.defaultTimeoutMs = options.defaultTimeoutMs ?? 5_000;
    this.defaultMaxOutputBytes = options.defaultMaxOutputBytes ?? 8_192;
    this.maxConcurrent = options.maxConcurrent ?? 4;
    this.auditCapacity = options.auditCapacity ?? 1_000;
    this.now = options.now ?? Date.now;
    if (options.sessionBudget !== undefined) {
      this.defaultSessionBudget = validateSessionBudget(options.sessionBudget);
    }
    if (options.capabilityPolicy !== undefined) {
      this.capabilityPolicy = validateCapabilityPolicy(options.capabilityPolicy);
    }
    if (options.approver !== undefined && typeof options.approver !== "function") {
      throw new ToolError("INVALID_OPTION", "approver must be a function");
    }
    this.approver = options.approver;
    this.approvalTimeoutMs = options.approvalTimeoutMs ?? 30_000;
    if (!Number.isFinite(this.approvalTimeoutMs) || this.approvalTimeoutMs <= 0) {
      throw new ToolError("INVALID_OPTION", "approvalTimeoutMs must be a finite number > 0");
    }
    if (
      options.redaction !== undefined &&
      options.redaction !== "strict" &&
      options.redaction !== "off"
    ) {
      throw new ToolError("INVALID_OPTION", 'redaction must be "strict" or "off"');
    }
    this.redactionMode = options.redaction ?? "strict";
    this.outputQuarantinePolicy = normalizeOutputQuarantine(
      options.outputQuarantine,
      "sandbox options",
    );
    this.piiEgressPolicy = normalizePiiEgress(options.piiEgress, "sandbox options");
    if (options.sleep !== undefined && typeof options.sleep !== "function") {
      throw new ToolError("INVALID_OPTION", "sleep must be a function");
    }
    if (options.random !== undefined && typeof options.random !== "function") {
      throw new ToolError("INVALID_OPTION", "random must be a function");
    }
    this.delegations = new DelegationRegistry(this.now);
    this.rateLimitPolicy = normalizeSandboxRateLimit(options.rateLimit);
    this.costBudgetPolicy = normalizeCostBudget(options.costBudget);
    this.sleepFn =
      options.sleep ?? ((ms) => new Promise<void>((resolve) => setTimeout(resolve, ms)));
    this.randomFn = options.random ?? Math.random;
    if (this.maxConcurrent < 1) throw new ToolError("INVALID_OPTION", "maxConcurrent must be >= 1");
    if (this.auditCapacity < 1) throw new ToolError("INVALID_OPTION", "auditCapacity must be >= 1");
  }

  /**
   * Issue root delegation authority to a parent agent: the tools
   * it may call, optional argument constraints, a budget, an
   * expiry, and a maximum delegation depth. The returned grant's
   * `id` is what `delegate` and `execute(..., { delegationId })`
   * take. Malformed specs throw `INVALID_DELEGATION`.
   */
  createDelegationRoot(spec: DelegationRootSpec): DelegationGrant {
    return this.delegations.createRoot(spec);
  }

  /**
   * Delegate a narrowed subset of a grant's authority to a
   * subagent. Widening in any dimension — tools, argument
   * constraints, budget share past the parent's remaining budget,
   * expiry, depth — throws a named `DELEGATION_*` error and
   * issues nothing. See `delegation.ts`.
   */
  delegate(parentId: string, spec: DelegationSpec): DelegationGrant {
    return this.delegations.delegate(parentId, spec);
  }

  /**
   * Revoke a delegation grant. The revocation cascades: every
   * descendant's next call denies with `DELEGATION_REVOKED`, and
   * no descendant can delegate further. Idempotent.
   */
  revokeDelegation(id: string, reason?: string): DelegationGrant {
    return this.delegations.revoke(id, reason);
  }

  /** Snapshot one delegation grant, or `undefined` for an unknown id. */
  delegationSnapshot(id: string): DelegationGrant | undefined {
    return this.delegations.snapshot(id);
  }

  /** Snapshots of every delegation grant, in issuance order. */
  listDelegations(): DelegationGrant[] {
    return this.delegations.list();
  }

  /**
   * Validate a presented definition and build the stored copy plus
   * its manifest. Shared by `register` and `refreshTool` so a
   * re-listing is held to exactly the registration rules (cost,
   * redaction, resilience, capabilities, fingerprintable schema).
   * The stored copy is defensive: description, schema, and
   * capabilities are deep-copied, so later mutation of the caller's
   * object cannot move the active definition or the pin.
   */
  private prepareTool(tool: ToolDefinition): {
    stored: ToolDefinition;
    manifest: ToolManifest;
    fingerprint: ToolManifestFingerprint;
  } {
    if (!tool.name) throw new ToolError("INVALID_TOOL", "tool name must be non-empty");
    if (
      tool.costUnits !== undefined &&
      (!Number.isFinite(tool.costUnits) || tool.costUnits < 0)
    ) {
      throw new ToolError("INVALID_TOOL", "costUnits must be a finite non-negative number");
    }
    if (
      tool.redaction !== undefined &&
      tool.redaction !== "strict" &&
      tool.redaction !== "off"
    ) {
      throw new ToolError(
        "INVALID_TOOL",
        `tool "${tool.name}" redaction must be "strict" or "off"`,
      );
    }
    const outputQuarantine = normalizeOutputQuarantine(
      tool.outputQuarantine,
      `tool "${tool.name}"`,
    );
    const piiEgress =
      tool.piiEgress === false
        ? false
        : normalizePiiEgress(tool.piiEgress, `tool "${tool.name}"`);
    const resilience = normalizeResilience(tool.resilience, tool.name, tool.idempotent);
    const rateLimit = normalizeToolRateLimit(tool.rateLimit, tool.name);
    const price = normalizeToolPrice(tool.price, tool.name);
    const capabilities = normalizeCapabilities(tool.capabilities, tool.name);
    const manifest = toolManifestOf({ ...tool, capabilities });
    const fingerprint = fingerprintToolManifest(manifest);
    const stored: ToolDefinition = {
      ...tool,
      description: manifest.description,
      inputSchema: cloneManifestValue(manifest.inputSchema),
      capabilities: [...capabilities],
      ...(outputQuarantine !== undefined
        ? { outputQuarantine: outputQuarantine as unknown as OutputQuarantinePolicy }
        : {}),
      ...(piiEgress !== undefined
        ? {
            piiEgress:
              piiEgress === false
                ? false
                : (piiEgress as unknown as PiiEgressPolicy),
          }
        : {}),
      ...(resilience !== undefined ? { resilience } : {}),
      ...(rateLimit !== undefined ? { rateLimit } : {}),
      ...(price !== undefined ? { price: price as unknown as ToolPrice } : {}),
    };
    if (outputQuarantine === undefined) delete stored.outputQuarantine;
    if (piiEgress === undefined) delete stored.piiEgress;
    if (resilience === undefined) delete stored.resilience;
    if (rateLimit === undefined) delete stored.rateLimit;
    if (price === undefined) delete stored.price;
    return { stored, manifest, fingerprint };
  }

  /**
   * Keep breaker state coherent across a definition swap: an
   * unchanged circuit-breaker policy keeps its failure history (the
   * upstream did not change), while an added, removed, or retuned
   * policy starts from a fresh breaker (or none) — carrying an open
   * breaker across a policy change would judge the new definition
   * by the old one's failures.
   */
  private syncBreaker(name: string, previous: ToolDefinition, next: ToolDefinition): void {
    const before = (previous.resilience as NormalizedResiliencePolicy | undefined)
      ?.circuitBreaker;
    const after = (next.resilience as NormalizedResiliencePolicy | undefined)?.circuitBreaker;
    if (JSON.stringify(before) === JSON.stringify(after)) return;
    if (after === undefined) this.breakers.delete(name);
    else this.breakers.set(name, new CircuitBreaker(name, after, this.now));
  }

  /** Effective per-tool bucket policy: tool declaration wins, `false` opts out. */
  private toolRatePolicy(
    tool: ToolDefinition,
  ): NormalizedRateLimitPolicy | undefined {
    if (tool.rateLimit === false) return undefined;
    return (
      (tool.rateLimit as NormalizedRateLimitPolicy | undefined) ??
      this.rateLimitPolicy?.perTool
    );
  }

  private toolBucket(tool: ToolDefinition): TokenBucket | undefined {
    const policy = this.toolRatePolicy(tool);
    if (policy === undefined) return undefined;
    let bucket = this.toolBuckets.get(tool.name);
    if (bucket === undefined) {
      bucket = new TokenBucket(policy, this.now());
      this.toolBuckets.set(tool.name, bucket);
    }
    return bucket;
  }

  private principalBucket(principal: string): TokenBucket | undefined {
    const policy = this.rateLimitPolicy?.perPrincipal;
    if (policy === undefined) return undefined;
    let bucket = this.principalBuckets.get(principal);
    if (bucket === undefined) {
      bucket = new TokenBucket(policy, this.now());
      this.principalBuckets.set(principal, bucket);
    }
    return bucket;
  }

  /**
   * Keep bucket state coherent across a definition swap, mirroring
   * `syncBreaker`: an unchanged effective policy keeps its tokens
   * and counters, an added/removed/retuned policy starts fresh —
   * carrying a drained bucket across a retune would judge the new
   * limit by the old one's traffic.
   */
  private syncRateBucket(
    name: string,
    previous: ToolDefinition,
    next: ToolDefinition,
  ): void {
    const before = this.toolRatePolicy(previous);
    const after = this.toolRatePolicy(next);
    if (JSON.stringify(before) === JSON.stringify(after)) return;
    if (after === undefined) this.toolBuckets.delete(name);
    else this.toolBuckets.set(name, new TokenBucket(after, this.now()));
  }

  private manifestAuditOf(name: string): ManifestAudit | undefined {
    const state = this.manifests.get(name);
    if (state === undefined) return undefined;
    if (state.pending === undefined) {
      return { status: "pinned", fingerprint: state.pinnedFingerprint };
    }
    return {
      status: "drifted",
      fingerprint: state.pinnedFingerprint,
      presentedFingerprint: state.pending.fingerprint.fingerprint,
      changedFields: [...state.pending.changedFields],
    };
  }

  private manifestSnapshotOf(name: string): ManifestSnapshot | undefined {
    const state = this.manifests.get(name);
    if (state === undefined) return undefined;
    return {
      name,
      status: state.pending === undefined ? "pinned" : "drifted",
      pinnedFingerprint: state.pinnedFingerprint,
      ...(state.pending !== undefined
        ? { presentedFingerprint: state.pending.fingerprint.fingerprint }
        : {}),
      changedFields:
        state.pending === undefined ? [] : [...state.pending.changedFields],
      pinnedAt: state.pinnedAt,
      history: state.history.map((event) => ({
        ...event,
        ...(event.changedFields !== undefined
          ? { changedFields: [...event.changedFields] }
          : {}),
      })),
    };
  }

  /**
   * Register a tool and pin its manifest fingerprint. The pin is
   * the approved description/schema/capabilities; see
   * `refreshTool` for how later upstream re-listings are judged
   * against it.
   */
  register(tool: ToolDefinition): void {
    if (tool.name && this.tools.has(tool.name)) {
      throw new ToolError("DUPLICATE_TOOL", `tool "${tool.name}" is already registered`);
    }
    const { stored, manifest, fingerprint } = this.prepareTool(tool);
    this.tools.set(tool.name, stored);
    const at = new Date(this.now()).toISOString();
    this.manifests.set(tool.name, {
      pinned: manifest,
      pinnedFingerprint: fingerprint.fingerprint,
      pinnedFields: fingerprint.fields,
      pinnedAt: at,
      history: [{ type: "pin", at, fingerprint: fingerprint.fingerprint }],
    });
    this.toolRateStats.set(tool.name, { admitted: 0, rejected: 0 });
    const resilience = stored.resilience as NormalizedResiliencePolicy | undefined;
    if (resilience?.circuitBreaker !== undefined) {
      this.breakers.set(
        tool.name,
        new CircuitBreaker(tool.name, resilience.circuitBreaker, this.now),
      );
    }
  }

  /**
   * Present an upstream re-listing of an already-registered tool
   * (e.g. an MCP `tools/list` refresh). The presented definition is
   * validated exactly as at registration; an invalid presentation
   * throws and changes nothing.
   *
   * - Identical manifest fingerprint: the new definition swaps in
   *   (the handler and non-manifest settings may update), any
   *   pending drift clears, and executions continue.
   * - Drifted manifest: the active definition does NOT swap. The
   *   presented definition is parked as pending, the tool enters
   *   the drifted state, and executions fail closed with
   *   `TOOL_MANIFEST_DRIFT` until `reapproveToolManifest` re-pins
   *   or a later refresh presents the pinned manifest again.
   *   Refreshing again while drifted replaces the pending
   *   presentation and recomputes the changed fields against the
   *   pin.
   *
   * Returns the manifest snapshot after the refresh. Throws
   * `TOOL_NOT_FOUND` for an unregistered name: a re-listing cannot
   * create a tool the operator never approved.
   */
  refreshTool(tool: ToolDefinition): ManifestSnapshot {
    const state = tool.name ? this.manifests.get(tool.name) : undefined;
    if (state === undefined) {
      throw new ToolError(
        "TOOL_NOT_FOUND",
        `tool "${String(tool.name)}" is not registered; refresh cannot register a new tool`,
      );
    }
    const { stored, manifest, fingerprint } = this.prepareTool(tool);
    const changedFields = (
      ["description", "inputSchema", "capabilities"] as ManifestField[]
    ).filter((field) => fingerprint.fields[field] !== state.pinnedFields[field]);
    const at = new Date(this.now()).toISOString();
    if (changedFields.length === 0) {
      const previous = this.tools.get(tool.name) as ToolDefinition;
      const cleared = state.pending;
      this.tools.set(tool.name, stored);
      this.syncBreaker(tool.name, previous, stored);
      this.syncRateBucket(tool.name, previous, stored);
      state.pending = undefined;
      state.history.push({
        type: "refresh",
        at,
        fingerprint: state.pinnedFingerprint,
        ...(cleared !== undefined
          ? {
              previousFingerprint: cleared.fingerprint.fingerprint,
              changedFields: [...cleared.changedFields],
            }
          : {}),
      });
    } else {
      state.pending = { tool: stored, manifest, fingerprint, changedFields };
      state.history.push({
        type: "drift-detected",
        at,
        fingerprint: fingerprint.fingerprint,
        previousFingerprint: state.pinnedFingerprint,
        changedFields: [...changedFields],
      });
    }
    return this.manifestSnapshotOf(tool.name) as ManifestSnapshot;
  }

  /**
   * Manifest state for a tool — pin, drift status, changed fields,
   * and lifecycle history — or undefined for an unknown name. The
   * snapshot is a defensive copy.
   */
  toolManifest(name: string): ManifestSnapshot | undefined {
    return this.manifestSnapshotOf(name);
  }

  /**
   * Re-approve a drifted manifest: swap the pending definition in
   * and move the pin to its fingerprint, keeping the previous
   * fingerprint and changed fields in history.
   *
   * Approval is fail-closed. With an approver configured it is
   * consulted (the ask carries `manifestDrift`, the presented
   * fingerprint as `argsHash`, and the presented capabilities) and
   * denial, timeout, error, or a malformed verdict throws the
   * matching `APPROVAL_*` code, leaves pin and active definition
   * untouched, and records the denied attempt in history. With no
   * approver configured, a non-empty `approvedBy` operator
   * attestation is required instead. Calling this on a tool that
   * is not drifted throws `MANIFEST_NOT_DRIFTED`; an unknown name
   * throws `TOOL_NOT_FOUND`. If the pending presentation changes
   * while approval is in flight, the verdict is discarded with
   * `MANIFEST_DRIFT_CHANGED` rather than applied to a manifest the
   * approver never saw.
   */
  async reapproveToolManifest(
    name: string,
    options: { approvedBy?: string } = {},
  ): Promise<ManifestSnapshot> {
    const state = this.manifests.get(name);
    if (state === undefined) {
      throw new ToolError("TOOL_NOT_FOUND", `tool "${name}" is not registered`);
    }
    const pending = state.pending;
    if (pending === undefined) {
      throw new ToolError(
        "MANIFEST_NOT_DRIFTED",
        `tool "${name}" manifest matches its pin; nothing to re-approve`,
      );
    }
    if (this.reapprovalsInFlight.has(name)) {
      throw new ToolError(
        "MANIFEST_REAPPROVAL_IN_PROGRESS",
        `a manifest re-approval for tool "${name}" is already in flight`,
      );
    }
    const scrubIdentity = (identity: string): string => {
      const trimmed = identity.trim();
      return this.redactionModeFor(name) === "off"
        ? trimmed
        : redactSecrets(trimmed).text;
    };
    const recordDenied = (code: string, approvedBy?: string): void => {
      state.history.push({
        type: "reapproval-denied",
        at: new Date(this.now()).toISOString(),
        fingerprint: pending.fingerprint.fingerprint,
        previousFingerprint: state.pinnedFingerprint,
        changedFields: [...pending.changedFields],
        ...(approvedBy !== undefined ? { approvedBy } : {}),
        reason: code,
      });
    };

    let approvedBy: string | undefined;
    if (this.approver === undefined) {
      const attestation = options.approvedBy?.trim();
      if (attestation === undefined || attestation.length === 0) {
        throw new ToolError(
          "APPROVAL_UNAVAILABLE",
          `re-approving tool "${name}" manifest requires an approver or a non-empty approvedBy attestation`,
        );
      }
      approvedBy = scrubIdentity(attestation);
    } else {
      const approver = this.approver;
      const request: ApprovalRequest = {
        tool: name,
        argsHash: pending.fingerprint.fingerprint,
        capabilities: [...(pending.tool.capabilities ?? ["destructive"])],
        requestedAt: new Date(this.now()).toISOString(),
        manifestFingerprint: state.pinnedFingerprint,
        manifestDrift: {
          pinnedFingerprint: state.pinnedFingerprint,
          presentedFingerprint: pending.fingerprint.fingerprint,
          changedFields: [...pending.changedFields],
        },
      };
      this.reapprovalsInFlight.add(name);
      let decision: ApprovalDecision;
      let timer: ReturnType<typeof setTimeout> | undefined;
      try {
        const approvalPromise = Promise.resolve().then(() => approver(request));
        approvalPromise.catch(() => undefined);
        decision = await Promise.race([
          approvalPromise,
          new Promise<never>((_resolve, reject) => {
            timer = setTimeout(() => reject(TIMEOUT_MARKER), this.approvalTimeoutMs);
          }),
        ]);
      } catch (err) {
        if (err === TIMEOUT_MARKER) {
          recordDenied("APPROVAL_TIMEOUT");
          throw new ToolError(
            "APPROVAL_TIMEOUT",
            `manifest re-approval for tool "${name}" timed out after ${this.approvalTimeoutMs}ms; pin unchanged`,
          );
        }
        recordDenied("APPROVAL_ERROR");
        const message = err instanceof Error ? err.message : String(err);
        throw new ToolError(
          "APPROVAL_ERROR",
          `approver for tool "${name}" manifest re-approval failed (${message}); pin unchanged`,
        );
      } finally {
        if (timer !== undefined) clearTimeout(timer);
        this.reapprovalsInFlight.delete(name);
      }
      const malformed =
        typeof decision !== "boolean" &&
        (decision === null ||
          typeof decision !== "object" ||
          typeof decision.approved !== "boolean" ||
          (decision.approver !== undefined && typeof decision.approver !== "string") ||
          (decision.reason !== undefined && typeof decision.reason !== "string"));
      if (malformed) {
        recordDenied("APPROVAL_ERROR");
        throw new ToolError(
          "APPROVAL_ERROR",
          `approver for tool "${name}" manifest re-approval returned a malformed verdict; pin unchanged`,
        );
      }
      const named =
        typeof decision === "boolean" ? undefined : decision.approver?.trim();
      if (named !== undefined && named.length > 0) approvedBy = scrubIdentity(named);
      const approved = typeof decision === "boolean" ? decision : decision.approved;
      if (!approved) {
        recordDenied("APPROVAL_DENIED", approvedBy);
        throw new ToolError(
          "APPROVAL_DENIED",
          `manifest re-approval denied for tool "${name}" (changed: ${pending.changedFields.join(", ")}); pin unchanged`,
        );
      }
      // The verdict covers the presented fingerprint it was shown.
      // If a refresh replaced or cleared the pending presentation
      // while approval was in flight, applying it would pin a
      // manifest nobody approved.
      if (state.pending !== pending) {
        recordDenied("MANIFEST_DRIFT_CHANGED", approvedBy);
        throw new ToolError(
          "MANIFEST_DRIFT_CHANGED",
          `tool "${name}" manifest presentation changed during re-approval; verdict discarded, pin unchanged`,
        );
      }
    }

    const previous = this.tools.get(name) as ToolDefinition;
    const previousFingerprint = state.pinnedFingerprint;
    this.tools.set(name, pending.tool);
    this.syncBreaker(name, previous, pending.tool);
    this.syncRateBucket(name, previous, pending.tool);
    state.pinned = pending.manifest;
    state.pinnedFingerprint = pending.fingerprint.fingerprint;
    state.pinnedFields = pending.fingerprint.fields;
    state.pinnedAt = new Date(this.now()).toISOString();
    state.pending = undefined;
    state.history.push({
      type: "reapproved",
      at: state.pinnedAt,
      fingerprint: state.pinnedFingerprint,
      previousFingerprint,
      changedFields: [...pending.changedFields],
      ...(approvedBy !== undefined ? { approvedBy } : {}),
    });
    return this.manifestSnapshotOf(name) as ManifestSnapshot;
  }

  listTools(): Array<{
    name: string;
    description: string;
    inputSchema: Schema;
    costUnits: number;
    capabilities: ToolCapability[];
    redaction: RedactionMode;
    /** Effective output-quarantine policy, or null when none applies. */
    outputQuarantine: NormalizedOutputQuarantinePolicy | null;
    /** Effective PII egress policy, "off" for an explicit opt-out, or null. */
    piiEgress: NormalizedPiiEgressPolicy | "off" | null;
    idempotent: boolean;
    resilience?: NormalizedResiliencePolicy;
    /** Effective per-tool rate-limit policy, or null when unlimited. */
    rateLimit: NormalizedRateLimitPolicy | null;
    /** Declared unit price, or null when the tool is unpriced. */
    price: NormalizedToolPrice | null;
    manifestFingerprint: string;
    manifestStatus: "pinned" | "drifted";
  }> {
    return [...this.tools.values()].map((tool) => {
      const { name, description, inputSchema, costUnits, capabilities, redaction, idempotent, resilience } = tool;
      return {
        name,
        description,
        inputSchema: cloneManifestValue(inputSchema),
        costUnits: costUnits ?? 1,
        capabilities: [...(capabilities ?? ["destructive"])],
        redaction: redaction ?? this.redactionMode,
        outputQuarantine: (() => {
          const policy = this.quarantinePolicyFor(name);
          return policy === undefined ? null : { ...policy };
        })(),
        piiEgress: (() => {
          const policy = this.piiPolicyFor(name);
          if (policy === undefined) return null;
          if (policy === "off") return "off" as const;
          return { mode: policy.mode, allow: [...policy.allow] };
        })(),
        idempotent: idempotent === true,
        manifestFingerprint: (this.manifests.get(name) as ManifestState).pinnedFingerprint,
        manifestStatus:
          (this.manifests.get(name) as ManifestState).pending === undefined
            ? ("pinned" as const)
            : ("drifted" as const),
        ...(resilience !== undefined
          ? {
              resilience: {
                ...(resilience.retry !== undefined
                  ? {
                      retry: {
                        ...resilience.retry,
                        ...(resilience.retry.retryableErrorCodes !== undefined
                          ? { retryableErrorCodes: [...resilience.retry.retryableErrorCodes] }
                          : {}),
                      },
                    }
                  : {}),
                ...(resilience.circuitBreaker !== undefined
                  ? { circuitBreaker: { ...resilience.circuitBreaker } }
                  : {}),
              } as NormalizedResiliencePolicy,
            }
          : {}),
        rateLimit: (() => {
          const policy = this.toolRatePolicy(tool);
          return policy === undefined ? null : { ...policy };
        })(),
        price: (() => {
          const price = tool.price as NormalizedToolPrice | undefined;
          return price === undefined ? null : { ...price };
        })(),
      };
    });
  }

  /**
   * Rate-limit accounting for every tool and every principal seen
   * so far: effective policy, tokens remaining now, and admitted /
   * rejected counts. Tools are sorted by rejections descending,
   * then name, so the most-limited tool surfaces first; principals
   * likewise. Principal identities are reported as declared —
   * this is the operator's own surface, unlike the audit log,
   * where the identity is secret-scrubbed.
   */
  rateLimitReport(): RateLimitReport {
    const nowMs = this.now();
    const tools = [...this.tools.values()].map((tool) => {
      const policy = this.toolRatePolicy(tool);
      const stats = this.toolRateStats.get(tool.name) ?? { admitted: 0, rejected: 0 };
      const bucket = policy === undefined ? undefined : this.toolBucket(tool);
      return {
        tool: tool.name,
        policy: policy === undefined ? null : { ...policy },
        ...(bucket !== undefined
          ? { tokensRemaining: bucket.snapshot(nowMs).tokensRemaining }
          : {}),
        admitted: stats.admitted,
        rejected: stats.rejected,
      };
    });
    tools.sort(
      (a, b) => b.rejected - a.rejected || (a.tool < b.tool ? -1 : a.tool > b.tool ? 1 : 0),
    );
    const principals = [...this.principalBuckets.entries()].map(([principal, bucket]) => {
      const snap = bucket.snapshot(nowMs);
      return {
        principal,
        policy: { ...bucket.policy },
        tokensRemaining: snap.tokensRemaining,
        admitted: snap.admitted,
        rejected: snap.rejected,
      };
    });
    principals.sort(
      (a, b) =>
        b.rejected - a.rejected ||
        (a.principal < b.principal ? -1 : a.principal > b.principal ? 1 : 0),
    );
    return {
      tools,
      principals,
      totalAdmitted: tools.reduce((sum, t) => sum + t.admitted, 0),
      totalRejected: tools.reduce((sum, t) => sum + t.rejected, 0),
    };
  }

  /**
   * Reset every rate-limit bucket to full and zero the counters,
   * forgetting principal buckets entirely. Historical audit
   * entries are not rewritten.
   */
  resetRateLimits(): void {
    this.toolBuckets.clear();
    this.principalBuckets.clear();
    for (const stats of this.toolRateStats.values()) {
      stats.admitted = 0;
      stats.rejected = 0;
    }
  }

  /**
   * Every settled charge for priced tools, oldest first. Each
   * entry names the audit sequence that incurred it, so the
   * ledger reconciles against `auditLog()` entry by entry.
   * Principal identities are reported as declared — the
   * operator's own surface, unlike the audit log, where the
   * identity is secret-scrubbed.
   */
  costLedger(): CostLedgerEntry[] {
    return this.accountant.entries();
  }

  /**
   * Spend aggregated by tool and by principal over an optional
   * `[fromMs, toMs)` window, summed from the ledger itself:
   * the total always equals both breakdown sums and an
   * independent recompute over `costLedger()`.
   */
  spendReport(range: { fromMs?: number; toMs?: number } = {}): SpendReport {
    return this.accountant.report(range);
  }

  /**
   * Forget every ledger entry and in-flight reservation,
   * resetting cost-budget windows. Historical audit entries
   * are not rewritten.
   */
  resetCostLedger(): void {
    this.accountant.reset();
  }

  /** Breaker snapshot for a tool, or undefined when it has no breaker. */
  circuitSnapshot(toolName: string): CircuitSnapshot | undefined {
    return this.breakers.get(toolName)?.snapshot();
  }

  /**
   * Manually close a tool's breaker and clear its failure count.
   * Returns the post-reset snapshot, or undefined when the tool has
   * no breaker. Historical audit entries are not rewritten.
   */
  resetCircuit(toolName: string): CircuitSnapshot | undefined {
    const breaker = this.breakers.get(toolName);
    if (breaker === undefined) return undefined;
    breaker.reset();
    return breaker.snapshot();
  }

  /** The capability gate is opt-in: policy or approver enables it. */
  private get capabilityGateEnabled(): boolean {
    return this.capabilityPolicy !== undefined || this.approver !== undefined;
  }

  private effectiveAction(tool: ToolDefinition): CapabilityAction {
    const capabilities = tool.capabilities ?? ["destructive"];
    let action: CapabilityAction = "allow";
    const consider = (candidate: CapabilityAction): void => {
      if (ACTION_STRICTNESS[candidate] > ACTION_STRICTNESS[action]) action = candidate;
    };
    for (const capability of capabilities) {
      consider(
        this.capabilityPolicy?.capabilities?.[capability] ??
          DEFAULT_CAPABILITY_ACTIONS[capability],
      );
    }
    const perTool = this.capabilityPolicy?.tools?.[tool.name];
    if (perTool !== undefined) consider(perTool);
    // A quorum entry tightens to requireApproval; it never loosens a deny.
    if (this.quorumFor(tool) !== undefined) consider("requireApproval");
    return action;
  }

  /**
   * The quorum governing a tool, if any: per-tool entry wins, else
   * the strictest capability entry (highest required, then smaller
   * eligible pool, then capability declaration order).
   */
  private quorumFor(tool: ToolDefinition): QuorumPolicy | undefined {
    const quorum = this.capabilityPolicy?.quorum;
    if (quorum === undefined) return undefined;
    const perTool = quorum.tools?.[tool.name];
    if (perTool !== undefined) return perTool;
    let best: QuorumPolicy | undefined;
    for (const capability of CAPABILITIES) {
      if (!(tool.capabilities ?? ["destructive"]).includes(capability)) continue;
      const candidate = quorum.capabilities?.[capability];
      if (candidate === undefined) continue;
      if (
        best === undefined ||
        candidate.required > best.required ||
        (candidate.required === best.required &&
          candidate.approvers.length < best.approvers.length)
      ) {
        best = candidate;
      }
    }
    return best;
  }

  /**
   * Open a budgeted session. Sessions are fully isolated: usage in one
   * never counts against another. Throws SESSION_EXISTS when the id is
   * already open; use `resetSession` to zero an existing session.
   */
  openSession(sessionId: string, budget?: SessionBudget): BudgetSnapshot {
    const id = validateSessionId(sessionId);
    if (this.sessions.has(id)) {
      throw new ToolError("SESSION_EXISTS", `session "${id}" is already open`);
    }
    const effective = budget ?? this.defaultSessionBudget;
    if (effective === undefined) {
      throw new ToolError(
        "INVALID_BUDGET",
        `session "${id}" needs a budget (none given and no default sessionBudget configured)`,
      );
    }
    const state: SessionState = {
      budget: validateSessionBudget(effective),
      usedCalls: 0,
      usedOutputBytes: 0,
      usedCostUnits: 0,
      reservedOutputBytes: 0,
    };
    this.sessions.set(id, state);
    return this.snapshotOf(id, state);
  }

  /** Current usage and remaining quota, or undefined for an unknown session. */
  budgetSnapshot(sessionId: string): BudgetSnapshot | undefined {
    const state = this.sessions.get(sessionId);
    return state === undefined ? undefined : this.snapshotOf(sessionId, state);
  }

  /**
   * Zero a session's usage counters, keeping its limits. Historical
   * audit entries are not rewritten; the reset starts a new accounting
   * epoch whose snapshots restart from zero. Reset between calls:
   * in-flight calls settle their charges into the new epoch.
   */
  resetSession(sessionId: string): BudgetSnapshot {
    const id = validateSessionId(sessionId);
    const state = this.sessions.get(id);
    if (state === undefined) {
      throw new ToolError("SESSION_NOT_FOUND", `session "${id}" is not open`);
    }
    state.usedCalls = 0;
    state.usedOutputBytes = 0;
    state.usedCostUnits = 0;
    return this.snapshotOf(id, state);
  }

  private snapshotOf(sessionId: string, state: SessionState): BudgetSnapshot {
    const { budget } = state;
    return {
      sessionId,
      usedCalls: state.usedCalls,
      usedOutputBytes: state.usedOutputBytes,
      usedCostUnits: state.usedCostUnits,
      ...(budget.maxCalls !== undefined
        ? { remainingCalls: Math.max(0, budget.maxCalls - state.usedCalls) }
        : {}),
      ...(budget.maxOutputBytes !== undefined
        ? { remainingOutputBytes: Math.max(0, budget.maxOutputBytes - state.usedOutputBytes) }
        : {}),
      ...(budget.maxCostUnits !== undefined
        ? { remainingCostUnits: Math.max(0, budget.maxCostUnits - state.usedCostUnits) }
        : {}),
    };
  }

  private budgetAuditOf(
    state: SessionState,
    charged: { calls: number; outputBytes: number; costUnits: number },
    exhaustedDimension?: BudgetDimension,
  ): BudgetAudit {
    const { budget } = state;
    return {
      chargedCalls: charged.calls,
      chargedOutputBytes: charged.outputBytes,
      chargedCostUnits: charged.costUnits,
      usedCalls: state.usedCalls,
      usedOutputBytes: state.usedOutputBytes,
      usedCostUnits: state.usedCostUnits,
      ...(budget.maxCalls !== undefined
        ? { remainingCalls: Math.max(0, budget.maxCalls - state.usedCalls) }
        : {}),
      ...(budget.maxOutputBytes !== undefined
        ? { remainingOutputBytes: Math.max(0, budget.maxOutputBytes - state.usedOutputBytes) }
        : {}),
      ...(budget.maxCostUnits !== undefined
        ? { remainingCostUnits: Math.max(0, budget.maxCostUnits - state.usedCostUnits) }
        : {}),
      ...(exhaustedDimension !== undefined ? { exhaustedDimension } : {}),
    };
  }

  get activeCount(): number {
    return this.active;
  }

  auditLog(): AuditEntry[] {
    return this.audit.map((entry) => ({
      ...entry,
      ...(entry.budget !== undefined ? { budget: { ...entry.budget } } : {}),
      ...(entry.capabilities !== undefined ? { capabilities: [...entry.capabilities] } : {}),
      ...(entry.approval !== undefined ? { approval: copyApprovalAudit(entry.approval) } : {}),
      redactions: { ...entry.redactions, byCategory: { ...entry.redactions.byCategory } },
      ...(entry.resilience !== undefined ? { resilience: { ...entry.resilience } } : {}),
      ...(entry.stream !== undefined ? { stream: { ...entry.stream } } : {}),
      ...(entry.manifest !== undefined
        ? { manifest: copyManifestAudit(entry.manifest) }
        : {}),
      ...(entry.rateLimit !== undefined ? { rateLimit: { ...entry.rateLimit } } : {}),
      ...(entry.cost !== undefined ? { cost: { ...entry.cost } } : {}),
      ...(entry.delegation !== undefined
        ? {
            delegation: {
              ...entry.delegation,
              chain: entry.delegation.chain.map((link) => ({ ...link })),
            },
          }
        : {}),
    }));
  }

  auditNdjson(): string {
    return this.audit.map((entry) => JSON.stringify(entry)).join("\n");
  }

  /** Dry-run verdicts, in their own log; never mixed into `auditLog()`. */
  planAuditLog(): PlanAuditEntry[] {
    return this.planAudit.map((entry) => ({
      ...entry,
      ...(entry.capabilities !== undefined ? { capabilities: [...entry.capabilities] } : {}),
      estimated: { ...entry.estimated },
      redactions: { ...entry.redactions, byCategory: { ...entry.redactions.byCategory } },
      ...(entry.circuit !== undefined ? { circuit: { ...entry.circuit } } : {}),
      ...(entry.manifest !== undefined
        ? { manifest: copyManifestAudit(entry.manifest) }
        : {}),
      ...(entry.rateLimit !== undefined ? { rateLimit: { ...entry.rateLimit } } : {}),
      ...(entry.cost !== undefined ? { cost: { ...entry.cost } } : {}),
    }));
  }

  planAuditNdjson(): string {
    return this.planAudit.map((entry) => JSON.stringify(entry)).join("\n");
  }

  private record(entry: Omit<AuditEntry, "seq" | "timestamp">): AuditEntry {
    this.seq += 1;
    const full: AuditEntry = {
      seq: this.seq,
      timestamp: new Date(this.now()).toISOString(),
      ...entry,
    };
    this.audit.push(full);
    while (this.audit.length > this.auditCapacity) this.audit.shift();
    return full;
  }

  /**
   * Effective redaction mode for a call: the tool's explicit
   * declaration wins over the sandbox default. Unregistered names
   * use the sandbox default.
   */
  private redactionModeFor(tool: string): RedactionMode {
    return this.tools.get(tool)?.redaction ?? this.redactionMode;
  }

  /**
   * Effective quarantine policy for a call: the tool's normalized
   * declaration wins over the sandbox default. `undefined` means
   * no policy applies and output is delivered as before.
   */
  private quarantinePolicyFor(
    tool: string,
  ): NormalizedOutputQuarantinePolicy | undefined {
    return (
      (this.tools.get(tool)?.outputQuarantine as
        | NormalizedOutputQuarantinePolicy
        | undefined) ?? this.outputQuarantinePolicy
    );
  }

  /**
   * Effective PII egress policy for a call: the tool's normalized
   * declaration wins over the sandbox default. `"off"` is an
   * explicit per-tool opt-out of a sandbox-wide policy (recorded
   * in the audit log); `undefined` means no guard applies.
   */
  private piiPolicyFor(
    tool: string,
  ): NormalizedPiiEgressPolicy | "off" | undefined {
    const declared = this.tools.get(tool)?.piiEgress;
    if (declared === false) {
      return this.piiEgressPolicy === undefined ? undefined : "off";
    }
    return (
      (declared as NormalizedPiiEgressPolicy | undefined) ??
      this.piiEgressPolicy
    );
  }

  private finish(
    startedAt: number,
    tool: string,
    args: unknown,
    partial: Omit<
      ExecutionResult,
      | "tool"
      | "durationMs"
      | "auditSeq"
      | "sessionId"
      | "budget"
      | "budgetDimension"
      | "capabilities"
      | "approval"
      | "redactions"
      | "resilience"
      | "manifest"
      | "rateLimit"
      | "cost"
      | "delegation"
    >,
    budgetCtx?: {
      sessionId: string;
      state?: SessionState;
      charged?: { calls: number; outputBytes: number; costUnits: number };
      exhaustedDimension?: BudgetDimension;
    },
    capabilityCtx?: { capabilities: ToolCapability[]; approval?: ApprovalAudit },
    outputRedactions?: RedactionSummary,
    rateAudit?: RateLimitAudit,
    costCtx?: CostFinishCtx,
    delegationCtx?: DelegationFinishCtx,
  ): ExecutionResult {
    // Redaction, final pass: output was scrubbed before truncation
    // (its counts arrive as outputRedactions); here the remaining
    // free-text surfaces are scrubbed in one place so no verdict
    // path can leak — the error message and validation issues the
    // caller sees, and the approver/reason text written to the
    // audit log. Mode "off" is an explicit declaration and is
    // recorded as such on the entry.
    const mode = this.redactionModeFor(tool);
    const redactions = emptyRedactionSummary(mode);
    if (outputRedactions !== undefined) {
      mergeRedactionSummaries(redactions, outputRedactions);
    }
    const scrub = (text: string): string => {
      if (mode === "off") return text;
      const result = redactSecrets(text);
      mergeRedactionSummaries(redactions, result.summary);
      return result.text;
    };
    const cleanPartial = {
      ...partial,
      ...(partial.errorMessage !== undefined
        ? { errorMessage: scrub(partial.errorMessage) }
        : {}),
      ...(partial.validationIssues !== undefined
        ? {
            validationIssues: partial.validationIssues.map((issue) => ({
              ...issue,
              path: scrub(issue.path),
              message: scrub(issue.message),
            })),
          }
        : {}),
    };
    const cleanApproval: ApprovalAudit | undefined =
      capabilityCtx?.approval !== undefined
        ? {
            ...copyApprovalAudit(capabilityCtx.approval),
            ...(capabilityCtx.approval.approver !== undefined
              ? { approver: scrub(capabilityCtx.approval.approver) }
              : {}),
            ...(capabilityCtx.approval.reason !== undefined
              ? { reason: scrub(capabilityCtx.approval.reason) }
              : {}),
            ...(capabilityCtx.approval.quorum !== undefined
              ? {
                  quorum: {
                    ...capabilityCtx.approval.quorum,
                    eligibleApprovers:
                      capabilityCtx.approval.quorum.eligibleApprovers.map(scrub),
                    decisions: capabilityCtx.approval.quorum.decisions.map((decision) => ({
                      ...decision,
                      approver: scrub(decision.approver),
                      ...(decision.reason !== undefined
                        ? { reason: scrub(decision.reason) }
                        : {}),
                    })),
                  },
                }
              : {}),
          }
        : undefined;
    const cleanRateLimit: RateLimitAudit | undefined =
      rateAudit !== undefined
        ? {
            ...rateAudit,
            ...(rateAudit.principal !== undefined
              ? { principal: scrub(rateAudit.principal) }
              : {}),
          }
        : undefined;
    // Cost settlement: release the worst-case reservation before
    // any spend figure is read, so the settled ledger charge
    // (appended below, against this entry's sequence) replaces
    // it exactly once. The principal identity is scrubbed here
    // like the rate-limit one; the ledger keeps it as declared.
    let cleanCost: CostAudit | undefined;
    if (costCtx !== undefined) {
      this.accountant.release(costCtx.reservation);
      cleanCost = {
        ...costCtx.audit,
        ...(costCtx.audit.principal !== undefined
          ? { principal: scrub(costCtx.audit.principal) }
          : {}),
      };
    }
    // Delegation settlement: an admitted call's budget-share
    // reservation lands in the chain's used counters before the
    // audit figures are read, so the record agrees with
    // enforcement. Identities are scrubbed like the principal.
    let cleanDelegation: DelegationAudit | undefined;
    if (delegationCtx !== undefined) {
      this.delegations.settle(delegationCtx.reservation);
      const settled = this.delegations.auditFor(
        delegationCtx.audit.grantId,
        delegationCtx.audit.charged,
        delegationCtx.audit.denialCode,
      );
      cleanDelegation = {
        ...settled,
        grantId: scrub(settled.grantId),
        ...(settled.principal !== undefined
          ? { principal: scrub(settled.principal) }
          : {}),
        chain: settled.chain.map((link) => ({
          ...link,
          grantId: scrub(link.grantId),
          principal: scrub(link.principal),
        })),
      };
    }
    const durationMs = Math.max(0, this.now() - startedAt);
    // Manifest state is derived here, in the one place every
    // verdict path funnels through, so allow/deny/timeout/error and
    // the CIRCUIT_OPEN fail-fast all carry the pin state that
    // governed the call. Unregistered names have no manifest.
    const manifest = this.manifestAuditOf(tool);
    const entry = this.record({
      tool,
      argsHash: hashArgs(args),
      decision: partial.decision,
      durationMs,
      truncated: partial.truncated,
      outputBytes: partial.outputBytes,
      ...(partial.errorCode !== undefined ? { errorCode: partial.errorCode } : {}),
      ...(budgetCtx !== undefined ? { sessionId: budgetCtx.sessionId } : {}),
      ...(budgetCtx?.state !== undefined
        ? {
            budget: this.budgetAuditOf(
              budgetCtx.state,
              budgetCtx.charged ?? { calls: 0, outputBytes: 0, costUnits: 0 },
              budgetCtx.exhaustedDimension,
            ),
          }
        : {}),
      ...(capabilityCtx !== undefined
        ? {
            capabilities: [...capabilityCtx.capabilities],
            ...(cleanApproval !== undefined ? { approval: cleanApproval } : {}),
          }
        : {}),
      redactions: { ...redactions, byCategory: { ...redactions.byCategory } },
      ...(partial.quarantine !== undefined
        ? {
            quarantine: {
              ...partial.quarantine,
              byCategory: { ...partial.quarantine.byCategory },
            },
          }
        : {}),
      ...(partial.pii !== undefined ? { pii: copyPiiSummary(partial.pii) } : {}),
      ...(partial.stream !== undefined ? { stream: { ...partial.stream } } : {}),
      ...(manifest !== undefined ? { manifest: copyManifestAudit(manifest) } : {}),
      ...(cleanRateLimit !== undefined ? { rateLimit: { ...cleanRateLimit } } : {}),
      ...(cleanCost !== undefined ? { cost: { ...cleanCost } } : {}),
      ...(cleanDelegation !== undefined
        ? {
            delegation: {
              ...cleanDelegation,
              chain: cleanDelegation.chain.map((link) => ({ ...link })),
            },
          }
        : {}),
    });
    if (costCtx !== undefined && cleanCost !== undefined) {
      if (costCtx.ledger !== undefined) {
        this.accountant.append({
          timestamp: entry.timestamp,
          tool,
          ...(costCtx.ledger.principal !== undefined
            ? { principal: costCtx.ledger.principal }
            : {}),
          ...(costCtx.ledger.sessionId !== undefined
            ? { sessionId: costCtx.ledger.sessionId }
            : {}),
          auditSeq: entry.seq,
          decision: partial.decision,
          priceBasis: costCtx.ledger.priceBasis,
          unitMicroUnits: costCtx.ledger.unitMicroUnits,
          ...(costCtx.ledger.deliveredBytes !== undefined
            ? { deliveredBytes: costCtx.ledger.deliveredBytes }
            : {}),
          amountMicroUnits: costCtx.ledger.amountMicroUnits,
        });
      }
      // Spend figures are read after settlement, from the same
      // ledger-plus-reservations totals the cost gate enforced,
      // so the record always agrees with enforcement.
      const costPolicy = this.costBudgetPolicy?.perPrincipal;
      const principal = costCtx.audit.principal;
      if (costPolicy !== undefined && principal !== undefined) {
        if (costPolicy.maxMicroUnitsPerDay !== undefined) {
          cleanCost.daySpentMicroUnits = this.accountant.daySpend(
            principal,
            this.now(),
          );
          cleanCost.dayLimitMicroUnits = costPolicy.maxMicroUnitsPerDay;
        }
        if (
          costPolicy.maxMicroUnitsPerSession !== undefined &&
          costCtx.sessionId !== undefined
        ) {
          cleanCost.sessionSpentMicroUnits = this.accountant.sessionSpend(
            principal,
            costCtx.sessionId,
          );
          cleanCost.sessionLimitMicroUnits = costPolicy.maxMicroUnitsPerSession;
        }
        entry.cost = { ...cleanCost };
      }
    }
    return {
      ...cleanPartial,
      ...(partial.quarantine !== undefined
        ? {
            quarantine: {
              ...partial.quarantine,
              byCategory: { ...partial.quarantine.byCategory },
            },
          }
        : {}),
      ...(partial.pii !== undefined ? { pii: copyPiiSummary(partial.pii) } : {}),
      ...(partial.stream !== undefined ? { stream: { ...partial.stream } } : {}),
      tool,
      durationMs,
      auditSeq: entry.seq,
      ...(budgetCtx !== undefined ? { sessionId: budgetCtx.sessionId } : {}),
      ...(budgetCtx?.state !== undefined
        ? { budget: this.snapshotOf(budgetCtx.sessionId, budgetCtx.state) }
        : {}),
      ...(budgetCtx?.exhaustedDimension !== undefined
        ? { budgetDimension: budgetCtx.exhaustedDimension }
        : {}),
      ...(capabilityCtx !== undefined
        ? {
            capabilities: [...capabilityCtx.capabilities],
            ...(cleanApproval !== undefined
              ? { approval: copyApprovalAudit(cleanApproval) }
              : {}),
          }
        : {}),
      redactions: { ...redactions, byCategory: { ...redactions.byCategory } },
      ...(manifest !== undefined ? { manifest: copyManifestAudit(manifest) } : {}),
      ...(cleanRateLimit !== undefined ? { rateLimit: { ...cleanRateLimit } } : {}),
      ...(cleanCost !== undefined ? { cost: { ...cleanCost } } : {}),
      ...(cleanDelegation !== undefined
        ? {
            delegation: {
              ...cleanDelegation,
              chain: cleanDelegation.chain.map((link) => ({ ...link })),
            },
          }
        : {}),
    };
  }


  /**
   * The session-budget verdict, shared by `execute` (real counters)
   * and `plan` (simulated counters) so a dry run can never drift
   * from the gate it previews. `usedOutputBytes` includes in-flight
   * or simulated reservations.
   */
  private budgetExhaustion(
    budget: SessionBudget,
    sessionId: string,
    used: { calls: number; costUnits: number; outputBytes: number },
    costUnits: number,
  ): { dimension: BudgetDimension; message: string } | undefined {
    if (budget.maxCalls !== undefined && used.calls + 1 > budget.maxCalls) {
      return {
        dimension: "calls",
        message: `session "${sessionId}" call budget exhausted (${used.calls}/${budget.maxCalls} calls used)`,
      };
    }
    if (
      budget.maxCostUnits !== undefined &&
      used.costUnits + costUnits > budget.maxCostUnits + COST_EPSILON
    ) {
      return {
        dimension: "costUnits",
        message: `session "${sessionId}" cost budget exhausted (${used.costUnits} + ${costUnits} would exceed ${budget.maxCostUnits} cost units)`,
      };
    }
    if (budget.maxOutputBytes !== undefined && used.outputBytes >= budget.maxOutputBytes) {
      return {
        dimension: "outputBytes",
        message: `session "${sessionId}" output byte budget exhausted (${used.outputBytes}/${budget.maxOutputBytes} bytes used)`,
      };
    }
    return undefined;
  }

  /**
   * Execute one tool call through every gate. Tools that declare
   * resilience get retry-with-backoff and/or circuit-breaker
   * semantics around the same single-attempt pipeline
   * (`executeOnce`): each attempt is independently gated, audited,
   * and budget-charged, gate denials are never retried, and an open
   * breaker fails fast with `CIRCUIT_OPEN` before approval, budget,
   * or the concurrency slot are touched. Argument validation runs
   * before the breaker claim, so malformed calls still report
   * `INVALID_ARGUMENTS` and never consume the half-open probe.
   */
  async execute(name: string, args: unknown, options: ExecuteOptions = {}): Promise<ExecutionResult> {
    const tool = this.tools.get(name);
    const resilience = tool?.resilience as NormalizedResiliencePolicy | undefined;
    if (tool === undefined || resilience === undefined) {
      return this.executeOnce(name, args, options);
    }
    // Manifest drift is judged before validation, retry, and the
    // breaker: a drifted tool denies in executeOnce without
    // consuming a probe, touching breaker state, or being retried.
    if (this.manifests.get(name)?.pending !== undefined) {
      return this.executeOnce(name, args, options);
    }
    if (validate(args, tool.inputSchema).length > 0) {
      return this.executeOnce(name, args, options);
    }
    const retry = resilience.retry;
    const maxAttempts = retry?.maxAttempts ?? 1;
    const breaker = this.breakers.get(name);
    const delaysMs: number[] = [];
    let attempts = 0;
    let stoppedReason: ResilienceStopReason | undefined;
    let last: ExecutionResult | undefined;
    // A quorum grant covers the logical call: it is asked once,
    // before the first attempt, and retry attempts reuse it (each
    // attempt's audit record carries the quorum accounting with
    // grantReused set). Single-approver approval is still asked
    // per attempt, as before.
    let quorumGrant: ApprovalAudit | undefined;

    for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
      if (breaker !== undefined) {
        const claim = breaker.claim();
        if (!claim.allowed) {
          stoppedReason = "circuit-open";
          if (last !== undefined) break;
          // Fail fast: no handler, no budget charge, no approval ask.
          const startedAt = this.now();
          const sessionId = options.sessionId;
          const sessionState =
            sessionId !== undefined ? this.sessions.get(sessionId) : undefined;
          const message = claim.probeInFlight
            ? `circuit breaker for tool "${name}" is half-open and its probe call is already in flight`
            : `circuit breaker for tool "${name}" is open; retry after ${claim.retryAfterMs ?? 0}ms`;
          const denied = this.finish(
            startedAt,
            name,
            args,
            {
              ok: false,
              decision: "deny",
              truncated: false,
              outputBytes: 0,
              errorCode: "CIRCUIT_OPEN",
              errorMessage: message,
            },
            sessionId !== undefined
              ? { sessionId, ...(sessionState !== undefined ? { state: sessionState } : {}) }
              : undefined,
            this.capabilityGateEnabled
              ? { capabilities: tool.capabilities ?? ["destructive"] }
              : undefined,
            undefined,
            undefined,
            undefined,
            options.delegationId !== undefined
              ? { audit: this.delegations.auditFor(options.delegationId, false) }
              : undefined,
          );
          this.annotateAudit(denied.auditSeq, {
            attempt: 0,
            maxAttempts,
            circuitState: breaker.snapshot().state,
          });
          return {
            ...denied,
            resilience: {
              attempts: 0,
              delaysMs,
              ...(retry !== undefined ? { stoppedReason } : {}),
              circuit: breaker.snapshot(),
            },
          };
        }
      }
      attempts += 1;
      const result = await this.executeOnce(
        name,
        args,
        options,
        quorumGrant !== undefined ? { quorumGrant } : undefined,
      );
      last = result;
      if (
        quorumGrant === undefined &&
        result.approval?.outcome === "approved" &&
        result.approval.quorum !== undefined
      ) {
        quorumGrant = copyApprovalAudit(result.approval);
      }
      if (breaker !== undefined) {
        if (result.decision === "allow") breaker.recordSuccess();
        else if (result.decision === "error" || result.decision === "timeout") {
          breaker.recordFailure();
        } else breaker.releaseProbe();
      }
      this.annotateAudit(result.auditSeq, {
        attempt,
        maxAttempts,
        ...(breaker !== undefined ? { circuitState: breaker.snapshot().state } : {}),
      });
      if (result.ok) break;
      if (retry === undefined) break;
      if (!isRetryable(result, retry)) {
        stoppedReason = "non-retryable";
        break;
      }
      if (attempt >= maxAttempts) {
        stoppedReason = "attempts-exhausted";
        break;
      }
      if (breaker !== undefined && breaker.snapshot().state === "open") {
        stoppedReason = "circuit-open";
        break;
      }
      const delay = backoffDelayMs(retry, attempt, this.randomFn);
      delaysMs.push(delay);
      try {
        await this.sleepFn(delay);
      } catch {
        stoppedReason = "backoff-error";
        break;
      }
    }

    const final = last as ExecutionResult;
    return {
      ...final,
      resilience: {
        attempts,
        delaysMs,
        ...(retry !== undefined && !final.ok && stoppedReason !== undefined
          ? { stoppedReason }
          : {}),
        ...(breaker !== undefined ? { circuit: breaker.snapshot() } : {}),
      },
    };
  }

  /** Attach the per-attempt resilience record to a just-written audit entry. */
  private annotateAudit(seq: number, resilience: ResilienceAudit): void {
    const entry = this.audit[this.audit.length - 1];
    if (entry !== undefined && entry.seq === seq) entry.resilience = resilience;
  }

  /** One gated execution attempt; `execute` wraps this with resilience. */
  private async executeOnce(
    name: string,
    args: unknown,
    options: ExecuteOptions = {},
    internal?: { quorumGrant?: ApprovalAudit },
  ): Promise<ExecutionResult> {
    const startedAt = this.now();
    const sessionId = options.sessionId;
    const sessionState =
      sessionId !== undefined ? this.sessions.get(sessionId) : undefined;
    // Budget context for calls that never execute: snapshot unchanged, no charges.
    const zeroCtx =
      sessionId !== undefined
        ? { sessionId, ...(sessionState !== undefined ? { state: sessionState } : {}) }
        : undefined;
    // Caller-declared principal: explicit option wins, session id is
    // the rate-limit fallback. A supplied-but-malformed principal is
    // remembered and denied at the rate gate, never silently
    // replaced by the fallback.
    // PII egress accounting for this call, set at gate 4 and
    // attached to every later verdict's partial.
    let piiSummary: PiiEgressSummary | undefined;
    const principalSupplied = options.principal !== undefined;
    let principal = principalSupplied
      ? normalizePrincipal(options.principal)
      : normalizePrincipal(sessionId);

    // Gate 1: allowlist. Unregistered names never reach a handler.
    const allowed = this.tools.has(name);
    if (!allowed) {
      return this.finish(
        startedAt,
        name,
        args,
        {
          ok: false,
          decision: "deny",
          truncated: false,
          outputBytes: 0,
          ...(piiSummary !== undefined ? { pii: piiSummary } : {}),
          errorCode: "TOOL_NOT_ALLOWED",
          errorMessage: `tool "${name}" is not registered`,
        },
        zeroCtx,
      );
    }
    const tool = this.tools.get(name) as ToolDefinition;

    // Gate 2: manifest pin. A drifted presentation blocks before
    // validation, cancellation, approval, and budget: the presented
    // schema is not the approved one, so validating against either
    // schema — or asking an approver to bless the call — would
    // already concede the unapproved manifest. The denial names
    // the changed fields and never echoes the new description or
    // schema text, which is exactly the poisoned surface.
    const manifestState = this.manifests.get(name);
    if (manifestState?.pending !== undefined) {
      return this.finish(
        startedAt,
        name,
        args,
        {
          ok: false,
          decision: "deny",
          truncated: false,
          outputBytes: 0,
          ...(piiSummary !== undefined ? { pii: piiSummary } : {}),
          errorCode: "TOOL_MANIFEST_DRIFT",
          errorMessage:
            `tool "${name}" manifest drift detected ` +
            `(changed: ${manifestState.pending.changedFields.join(", ")}); ` +
            `execution blocked until the new manifest is re-approved`,
        },
        zeroCtx,
        this.capabilityGateEnabled
          ? { capabilities: tool.capabilities ?? ["destructive"] }
          : undefined,
      );
    }

    // Gate 3: argument validation against the tool's schema.
    const issues = validate(args, tool.inputSchema);
    if (issues.length > 0) {
      return this.finish(
        startedAt,
        name,
        args,
        {
          ok: false,
          decision: "deny",
          truncated: false,
          outputBytes: 0,
          ...(piiSummary !== undefined ? { pii: piiSummary } : {}),
          errorCode: "INVALID_ARGUMENTS",
          errorMessage: `arguments failed validation (${issues.length} issue${issues.length === 1 ? "" : "s"})`,
          validationIssues: issues,
        },
        zeroCtx,
      );
    }

    // Caller cancellation before anything is charged or asked: an
    // already-aborted signal fails closed with no handler run, no
    // approval ask, and no budget charge.
    if (options.signal?.aborted) {
      return this.finish(
        startedAt,
        name,
        args,
        {
          ok: false,
          decision: "error",
          truncated: false,
          outputBytes: 0,
          ...(piiSummary !== undefined ? { pii: piiSummary } : {}),
          errorCode: "CANCELLED",
          errorMessage: `tool "${name}" was cancelled by the caller before execution`,
        },
        zeroCtx,
      );
    }

    // Gate 4: PII egress. When a policy applies, argument strings
    // are scanned for personal data before delegation, approval,
    // rate limiting, and execution, so every downstream judge —
    // and the handler — sees the same arguments. Block denies
    // here and spends nothing; mask substitutes placeholders in a
    // clone (the caller's object is never mutated, and the audit
    // hash covers the masked arguments actually sent); audit
    // records and passes through. An explicit per-tool opt-out of
    // a sandbox-wide policy is recorded as mode "off".
    const piiPolicy = this.piiPolicyFor(name);
    if (piiPolicy === "off") {
      piiSummary = emptyPiiSummary("off");
    } else if (piiPolicy !== undefined) {
      const guard = guardPiiEgress(args, piiPolicy);
      piiSummary = guard.summary;
      if (guard.blocked) {
        const where = guard.summary.findings
          .filter((finding) => !finding.allowed)
          .slice(0, 5)
          .map((finding) => `${finding.category} at ${finding.path}`)
          .join(", ");
        return this.finish(
          startedAt,
          name,
          args,
          {
            ok: false,
            decision: "deny",
            truncated: false,
            outputBytes: 0,
            ...(piiSummary !== undefined ? { pii: piiSummary } : {}),
            errorCode: "PII_EGRESS_BLOCKED",
            errorMessage:
              `tool "${name}" arguments carry ${guard.summary.total} ` +
              `PII finding${guard.summary.total === 1 ? "" : "s"}` +
              (where.length > 0 ? ` (${where})` : "") +
              `; blocked by the PII egress policy before execution`,
          },
          zeroCtx,
        );
      }
      args = guard.args;
    }

    // Gate 5: subagent delegation. A call carrying a delegationId
    // must sit inside the grant's narrowed authority (tool subset,
    // argument constraints, budget share, expiry, unrevoked
    // chain, matching principal). Checked after validation (the
    // constraints judge well-formed arguments) and before
    // capability/quorum approval, rate limiting, session budget,
    // and cost, so an out-of-scope subagent call never reaches an
    // approver and spends no tokens, budget, or money. The share
    // itself is reserved at admission below, after every gate,
    // with a re-check there: revocation or expiry during an
    // approval wait still blocks the call, and gate denials
    // charge no share. With no explicit principal, the grant's
    // principal attributes the call from here on (approver, rate
    // bucket, cost ledger, handler); a malformed explicit
    // principal is left for the rate gate's INVALID_PRINCIPAL.
    let delegationCtx: DelegationFinishCtx | undefined;
    if (options.delegationId !== undefined) {
      const verdict = this.delegations.check(options.delegationId, {
        tool: name,
        args,
        costUnits: tool.costUnits ?? 1,
        ...(principalSupplied && principal !== undefined ? { principal } : {}),
      });
      delegationCtx = { audit: verdict.audit };
      if (!verdict.allowed) {
        return this.finish(
          startedAt,
          name,
          args,
          {
            ok: false,
            decision: "deny",
            truncated: false,
            outputBytes: 0,
            ...(piiSummary !== undefined ? { pii: piiSummary } : {}),
            errorCode: verdict.errorCode,
            errorMessage: verdict.message,
          },
          zeroCtx,
          undefined,
          undefined,
          undefined,
          undefined,
          delegationCtx,
        );
      }
      if (!principalSupplied && verdict.audit.principal !== undefined) {
        principal = verdict.audit.principal;
      }
    }

    // Gate 6: capability policy and human approval. Runs after
    // validation (the approver only sees well-formed calls) and
    // before budget reservation and the concurrency slot, so a
    // denied or unapproved call charges nothing and holds no slot
    // while a human decides. Every non-allow outcome fails closed:
    // policy deny, approval refused, approval timeout, approver
    // error, malformed verdict, and requireApproval with no
    // approver configured all keep the handler from running.
    const capabilities = tool.capabilities ?? ["destructive"];
    let capabilityCtx:
      | { capabilities: ToolCapability[]; approval?: ApprovalAudit }
      | undefined = this.capabilityGateEnabled ? { capabilities } : undefined;
    if (capabilityCtx !== undefined) {
      const action = this.effectiveAction(tool);
      if (action !== "allow") {
        const argsHash = hashArgs(args);
        const auditBase = { action, capabilities, argsHash };
        const denyWith = (
          outcome: ApprovalAudit["outcome"],
          errorCode: string,
          errorMessage: string,
          extra?: { approver?: string; reason?: string; quorum?: QuorumAudit },
        ): ExecutionResult =>
          this.finish(
            startedAt,
            name,
            args,
            {
              ok: false,
              decision: "deny",
              truncated: false,
              outputBytes: 0,
              ...(piiSummary !== undefined ? { pii: piiSummary } : {}),
              errorCode,
              errorMessage,
            },
            zeroCtx,
            {
              capabilities,
              approval: {
                ...auditBase,
                outcome,
                ...(extra?.approver !== undefined ? { approver: extra.approver } : {}),
                ...(extra?.reason !== undefined ? { reason: extra.reason } : {}),
                ...(extra?.quorum !== undefined ? { quorum: extra.quorum } : {}),
                decidedAt: new Date(this.now()).toISOString(),
              },
            },
            undefined,
            undefined,
            undefined,
            delegationCtx,
          );
        if (action === "deny") {
          return denyWith(
            "denied",
            "CAPABILITY_DENIED",
            `tool "${name}" (${capabilities.join(", ")}) is denied by capability policy`,
          );
        }
        const quorum = this.quorumFor(tool);
        if (quorum !== undefined && internal?.quorumGrant?.quorum !== undefined) {
          // Retry attempt: reuse the first attempt's quorum grant
          // instead of asking every approver again.
          const grant = copyApprovalAudit(internal.quorumGrant);
          capabilityCtx = {
            capabilities,
            approval: {
              ...grant,
              quorum: { ...(grant.quorum as QuorumAudit), grantReused: true },
            },
          };
        } else if (this.approver === undefined) {
          return denyWith(
            "unavailable",
            "APPROVAL_UNAVAILABLE",
            `tool "${name}" (${capabilities.join(", ")}) requires approval but no approver is configured`,
          );
        } else if (quorum !== undefined) {
          const approver = this.approver;
          const windowMs = quorum.windowMs ?? this.approvalTimeoutMs;
          const startedMs = this.now();
          const eligibleKeys = new Set(quorum.approvers.map(normalizeApproverIdentity));
          const decisions: QuorumDecisionAudit[] = [];
          const countedKeys = new Set<string>();
          type QuorumVerdict =
            | { kind: "approved" }
            | { kind: "vetoed" | "ineligible"; approver: string; reason?: string }
            | { kind: "timeout" | "not-reached" }
            | { kind: "error"; message: string };
          const verdict = await new Promise<QuorumVerdict>((resolve) => {
            let settled = false;
            let pending = quorum.approvers.length;
            const settle = (value: QuorumVerdict): void => {
              if (settled) return;
              settled = true;
              clearTimeout(timer);
              resolve(value);
            };
            const timer = setTimeout(() => settle({ kind: "timeout" }), windowMs);
            for (const asked of quorum.approvers) {
              const request: ApprovalRequest = {
                tool: name,
                argsHash,
                capabilities: [...capabilities],
                ...(sessionId !== undefined ? { sessionId } : {}),
                ...(principal !== undefined ? { principal } : {}),
                requestedAt: new Date(startedMs).toISOString(),
                manifestFingerprint: (this.manifests.get(name) as ManifestState)
                  .pinnedFingerprint,
                quorum: {
                  required: quorum.required,
                  eligibleApprovers: [...quorum.approvers],
                  approver: asked,
                  windowMs,
                  expiresAt: new Date(startedMs + windowMs).toISOString(),
                },
              };
              Promise.resolve()
                .then(() => approver(request))
                .then((decision) => {
                  // Verdicts after the quorum settled (m reached,
                  // veto, window expiry) are ignored and never
                  // execute anything on their own.
                  if (settled) return;
                  const malformed =
                    typeof decision !== "boolean" &&
                    (decision === null ||
                      typeof decision !== "object" ||
                      typeof decision.approved !== "boolean" ||
                      (decision.approver !== undefined &&
                        typeof decision.approver !== "string") ||
                      (decision.reason !== undefined && typeof decision.reason !== "string"));
                  if (malformed) {
                    settle({
                      kind: "error",
                      message: `approver for tool "${name}" returned a malformed verdict; not executed`,
                    });
                    return;
                  }
                  const approved =
                    typeof decision === "boolean" ? decision : decision.approved;
                  const named =
                    typeof decision === "boolean" ? undefined : decision.approver?.trim();
                  const identity = named !== undefined && named.length > 0 ? named : asked;
                  const reason =
                    typeof decision === "boolean" ? undefined : decision.reason;
                  const key = normalizeApproverIdentity(identity);
                  const decidedAt = new Date(this.now()).toISOString();
                  if (!eligibleKeys.has(key)) {
                    decisions.push({
                      approver: identity,
                      approved,
                      ...(reason !== undefined ? { reason } : {}),
                      decidedAt,
                      counted: false,
                      ineligible: true,
                    });
                    settle({
                      kind: "ineligible",
                      approver: identity,
                      ...(reason !== undefined ? { reason } : {}),
                    });
                    return;
                  }
                  if (!approved) {
                    decisions.push({
                      approver: identity,
                      approved: false,
                      ...(reason !== undefined ? { reason } : {}),
                      decidedAt,
                      counted: false,
                    });
                    settle({
                      kind: "vetoed",
                      approver: identity,
                      ...(reason !== undefined ? { reason } : {}),
                    });
                    return;
                  }
                  const duplicate = countedKeys.has(key);
                  if (!duplicate) countedKeys.add(key);
                  decisions.push({
                    approver: identity,
                    approved: true,
                    ...(reason !== undefined ? { reason } : {}),
                    decidedAt,
                    counted: !duplicate,
                    ...(duplicate ? { duplicate: true } : {}),
                  });
                  pending -= 1;
                  if (countedKeys.size >= quorum.required) settle({ kind: "approved" });
                  else if (pending <= 0) settle({ kind: "not-reached" });
                })
                .catch((err: unknown) => {
                  if (settled) return;
                  const message = err instanceof Error ? err.message : String(err);
                  settle({
                    kind: "error",
                    message: `approver for tool "${name}" failed (${message}); not executed`,
                  });
                });
            }
          });
          const quorumAudit: QuorumAudit = {
            required: quorum.required,
            eligibleApprovers: [...quorum.approvers],
            windowMs,
            approvalsCounted: countedKeys.size,
            decisions,
          };
          if (verdict.kind === "vetoed") {
            return denyWith(
              "vetoed",
              "APPROVAL_VETOED",
              `approval vetoed by "${verdict.approver}" for tool "${name}" (${capabilities.join(", ")}); not executed`,
              {
                approver: verdict.approver,
                ...(verdict.reason !== undefined ? { reason: verdict.reason } : {}),
                quorum: quorumAudit,
              },
            );
          }
          if (verdict.kind === "ineligible") {
            return denyWith(
              "denied",
              "APPROVAL_QUORUM_INELIGIBLE",
              `approval decision from ineligible approver "${verdict.approver}" for tool "${name}"; not executed`,
              {
                approver: verdict.approver,
                ...(verdict.reason !== undefined ? { reason: verdict.reason } : {}),
                quorum: quorumAudit,
              },
            );
          }
          if (verdict.kind === "timeout") {
            return denyWith(
              "timeout",
              "APPROVAL_QUORUM_TIMEOUT",
              `approval quorum for tool "${name}" reached ${countedKeys.size}/${quorum.required} within ${windowMs}ms; not executed`,
              { quorum: quorumAudit },
            );
          }
          if (verdict.kind === "not-reached") {
            return denyWith(
              "denied",
              "APPROVAL_QUORUM_NOT_REACHED",
              `approval quorum for tool "${name}" reached ${countedKeys.size}/${quorum.required} and every eligible approver has responded; not executed`,
              { quorum: quorumAudit },
            );
          }
          if (verdict.kind === "error") {
            return denyWith("error", "APPROVAL_ERROR", verdict.message, {
              quorum: quorumAudit,
            });
          }
          capabilityCtx = {
            capabilities,
            approval: {
              ...auditBase,
              outcome: "approved",
              quorum: quorumAudit,
              decidedAt: new Date(this.now()).toISOString(),
            },
          };
        } else {
        const request: ApprovalRequest = {
          tool: name,
          argsHash,
          capabilities: [...capabilities],
          ...(sessionId !== undefined ? { sessionId } : {}),
          ...(principal !== undefined ? { principal } : {}),
          requestedAt: new Date(this.now()).toISOString(),
          manifestFingerprint: (this.manifests.get(name) as ManifestState)
            .pinnedFingerprint,
        };
        const approver = this.approver;
        let timer: ReturnType<typeof setTimeout> | undefined;
        let decision: ApprovalDecision;
        try {
          const approvalPromise = Promise.resolve().then(() => approver(request));
          // A verdict that arrives after the timeout must not surface
          // as an unhandled rejection; the timeout verdict stands.
          approvalPromise.catch(() => undefined);
          decision = await Promise.race([
            approvalPromise,
            new Promise<never>((_resolve, reject) => {
              timer = setTimeout(() => reject(TIMEOUT_MARKER), this.approvalTimeoutMs);
            }),
          ]);
        } catch (err) {
          if (err === TIMEOUT_MARKER) {
            return denyWith(
              "timeout",
              "APPROVAL_TIMEOUT",
              `approval for tool "${name}" timed out after ${this.approvalTimeoutMs}ms; not executed`,
            );
          }
          const message = err instanceof Error ? err.message : String(err);
          return denyWith(
            "error",
            "APPROVAL_ERROR",
            `approver for tool "${name}" failed (${message}); not executed`,
            { reason: message },
          );
        } finally {
          if (timer !== undefined) clearTimeout(timer);
        }
        const malformed =
          typeof decision !== "boolean" &&
          (decision === null ||
            typeof decision !== "object" ||
            typeof decision.approved !== "boolean" ||
            (decision.approver !== undefined && typeof decision.approver !== "string") ||
            (decision.reason !== undefined && typeof decision.reason !== "string"));
        if (malformed) {
          return denyWith(
            "error",
            "APPROVAL_ERROR",
            `approver for tool "${name}" returned a malformed verdict; not executed`,
          );
        }
        const approved = typeof decision === "boolean" ? decision : decision.approved;
        const approverName = typeof decision === "boolean" ? undefined : decision.approver;
        const reason = typeof decision === "boolean" ? undefined : decision.reason;
        if (!approved) {
          return denyWith(
            "denied",
            "APPROVAL_DENIED",
            `approval denied for tool "${name}" (${capabilities.join(", ")}); not executed`,
            {
              ...(approverName !== undefined ? { approver: approverName } : {}),
              ...(reason !== undefined ? { reason } : {}),
            },
          );
        }
        capabilityCtx = {
          capabilities,
          approval: {
            ...auditBase,
            outcome: "approved",
            ...(approverName !== undefined ? { approver: approverName } : {}),
            ...(reason !== undefined ? { reason } : {}),
            decidedAt: new Date(this.now()).toISOString(),
          },
        };
        }
      }
    }

    // Gate 7: rate limit. Peeked here — after manifest, validation,
    // and approval, so drift and approval denials spend no tokens —
    // but charged only at the reservation point below, in the same
    // synchronous step as the budget and concurrency slot. Budget
    // and concurrency denials therefore spend no tokens either, and
    // a rate-limited call spends no budget. The peek, the budget
    // check, the concurrency check, and the charge are one
    // synchronous sequence (no await between them), so concurrent
    // calls cannot both spend the last token.
    const toolBucket = this.toolBucket(tool);
    const principalPolicy = this.rateLimitPolicy?.perPrincipal;
    const rateApplies = toolBucket !== undefined || principalPolicy !== undefined;
    let principalBucket: TokenBucket | undefined;
    if (principalSupplied && principal === undefined) {
      return this.finish(
        startedAt,
        name,
        args,
        {
          ok: false,
          decision: "deny",
          truncated: false,
          outputBytes: 0,
          ...(piiSummary !== undefined ? { pii: piiSummary } : {}),
          errorCode: "INVALID_PRINCIPAL",
          errorMessage:
            "principal must be a non-empty string of at most 256 characters without control characters",
        },
        zeroCtx,
        capabilityCtx,
        undefined,
        rateApplies ? { charged: false } : undefined,
        undefined,
        delegationCtx,
      );
    }
    if (principalPolicy !== undefined && principal === undefined) {
      return this.finish(
        startedAt,
        name,
        args,
        {
          ok: false,
          decision: "deny",
          truncated: false,
          outputBytes: 0,
          ...(piiSummary !== undefined ? { pii: piiSummary } : {}),
          errorCode: "PRINCIPAL_REQUIRED",
          errorMessage: `tool "${name}" is rate limited per principal; supply a principal (or run in a session) so the call can be attributed`,
        },
        zeroCtx,
        capabilityCtx,
        undefined,
        { charged: false },
        undefined,
        delegationCtx,
      );
    }
    if (principalPolicy !== undefined && principal !== undefined) {
      principalBucket = this.principalBucket(principal);
    }
    const rateNowMs = this.now();
    const toolPeek = toolBucket?.peek(rateNowMs);
    const principalPeek = principalBucket?.peek(rateNowMs);
    if (
      (toolPeek !== undefined && !toolPeek.allowed) ||
      (principalPeek !== undefined && !principalPeek.allowed)
    ) {
      // The governing dimension is the one the caller must wait
      // longest for; ties name the tool bucket.
      const toolRetry = toolPeek !== undefined && !toolPeek.allowed ? toolPeek.retryAfterMs : -1;
      const principalRetry =
        principalPeek !== undefined && !principalPeek.allowed
          ? principalPeek.retryAfterMs
          : -1;
      const limitedBy: RateLimitDimension =
        principalRetry > toolRetry ? "principal" : "tool";
      const retryAfterMs = Math.max(toolRetry, principalRetry);
      if (toolPeek !== undefined && !toolPeek.allowed) toolBucket?.noteRejected();
      if (principalPeek !== undefined && !principalPeek.allowed) {
        principalBucket?.noteRejected();
      }
      const stats = this.toolRateStats.get(name);
      if (stats !== undefined) stats.rejected += 1;
      return this.finish(
        startedAt,
        name,
        args,
        {
          ok: false,
          decision: "deny",
          truncated: false,
          outputBytes: 0,
          ...(piiSummary !== undefined ? { pii: piiSummary } : {}),
          errorCode: "RATE_LIMITED",
          errorMessage:
            limitedBy === "tool"
              ? `tool "${name}" rate limit exceeded; retry after ${retryAfterMs}ms`
              : `principal rate limit exceeded for tool "${name}"; retry after ${retryAfterMs}ms`,
        },
        zeroCtx,
        capabilityCtx,
        undefined,
        {
          ...(principal !== undefined ? { principal } : {}),
          charged: false,
          ...(toolPeek !== undefined
            ? { toolTokensRemaining: toolPeek.tokensRemaining }
            : {}),
          ...(principalPeek !== undefined
            ? { principalTokensRemaining: principalPeek.tokensRemaining }
            : {}),
          limitedBy,
          retryAfterMs,
        },
        undefined,
        delegationCtx,
      );
    }

    // Gate 8: session budget. Checked before execution, never after:
    // an over-budget call is denied by dimension and its handler does
    // not run. Calls and cost are known up front; bytes are enforced
    // against settled plus reserved bytes, with the reservation below
    // tightening this call's output cap to the remaining allowance.
    if (sessionId !== undefined && sessionState === undefined) {
      return this.finish(
        startedAt,
        name,
        args,
        {
          ok: false,
          decision: "deny",
          truncated: false,
          outputBytes: 0,
          ...(piiSummary !== undefined ? { pii: piiSummary } : {}),
          errorCode: "SESSION_NOT_FOUND",
          errorMessage: `session "${sessionId}" is not open`,
        },
        { sessionId },
        capabilityCtx,
        undefined,
        rateApplies
          ? {
              ...(principal !== undefined ? { principal } : {}),
              charged: false,
              ...(toolPeek !== undefined
                ? { toolTokensRemaining: toolPeek.tokensRemaining }
                : {}),
              ...(principalPeek !== undefined
                ? { principalTokensRemaining: principalPeek.tokensRemaining }
                : {}),
            }
          : undefined,
        undefined,
        delegationCtx,
      );
    }
    const costUnits = tool.costUnits ?? 1;
    if (sessionState !== undefined && sessionId !== undefined) {
      const exhaustion = this.budgetExhaustion(
        sessionState.budget,
        sessionId,
        {
          calls: sessionState.usedCalls,
          costUnits: sessionState.usedCostUnits,
          outputBytes: sessionState.usedOutputBytes + sessionState.reservedOutputBytes,
        },
        costUnits,
      );
      if (exhaustion !== undefined) {
        const exhausted = exhaustion.dimension;
        const exhaustedMessage = exhaustion.message;
        return this.finish(
          startedAt,
          name,
          args,
          {
            ok: false,
            decision: "deny",
            truncated: false,
            outputBytes: 0,
            ...(piiSummary !== undefined ? { pii: piiSummary } : {}),
            errorCode: "BUDGET_EXHAUSTED",
            errorMessage: exhaustedMessage,
          },
          { sessionId, state: sessionState, exhaustedDimension: exhausted },
          capabilityCtx,
          undefined,
          rateApplies
            ? {
                ...(principal !== undefined ? { principal } : {}),
                charged: false,
                ...(toolPeek !== undefined
                  ? { toolTokensRemaining: toolPeek.tokensRemaining }
                  : {}),
                ...(principalPeek !== undefined
                  ? { principalTokensRemaining: principalPeek.tokensRemaining }
                  : {}),
              }
            : undefined,
          undefined,
          delegationCtx,
        );
      }
    }

    // Gate 9: cost budget. A priced tool's worst-case money
    // charge (per-byte prices at the full effective output cap,
    // tightened to the session's remaining byte allowance) is
    // checked against the principal's per-day, then per-session,
    // ceiling — after the volume budget, so a call both budgets
    // would deny names BUDGET_EXHAUSTED, and before the
    // concurrency slot, so a cost denial holds no slot, spends
    // no rate tokens, and charges no session budget. The amount
    // is reserved at the admission point below and settled to
    // the actual charge when the call finishes.
    const timeoutMs = options.timeoutMs ?? tool.timeoutMs ?? this.defaultTimeoutMs;
    const maxOutputBytes = options.maxOutputBytes ?? tool.maxOutputBytes ?? this.defaultMaxOutputBytes;
    const price = tool.price as NormalizedToolPrice | undefined;
    const costPolicy = this.costBudgetPolicy?.perPrincipal;
    let estimateCapBytes = maxOutputBytes;
    if (sessionState?.budget.maxOutputBytes !== undefined) {
      estimateCapBytes = Math.min(
        maxOutputBytes,
        Math.max(
          0,
          sessionState.budget.maxOutputBytes -
            sessionState.usedOutputBytes -
            sessionState.reservedOutputBytes,
        ),
      );
    }
    const costEstimate =
      price === undefined ? 0 : worstCaseChargeMicroUnits(price, estimateCapBytes);
    const unchargedRateAudit = (): RateLimitAudit | undefined =>
      rateApplies
        ? {
            ...(principal !== undefined ? { principal } : {}),
            charged: false,
            ...(toolPeek !== undefined
              ? { toolTokensRemaining: toolPeek.tokensRemaining }
              : {}),
            ...(principalPeek !== undefined
              ? { principalTokensRemaining: principalPeek.tokensRemaining }
              : {}),
          }
        : undefined;
    const deniedCostCtx = (
      exhaustedWindow?: "day" | "session",
    ): CostFinishCtx | undefined =>
      price === undefined
        ? undefined
        : {
            audit: {
              ...(principal !== undefined ? { principal } : {}),
              charged: false,
              amountMicroUnits: 0,
              priceBasis: price.basis,
              unitMicroUnits: price.microUnits,
              ...(exhaustedWindow !== undefined ? { exhaustedWindow } : {}),
            },
            ...(sessionId !== undefined ? { sessionId } : {}),
          };
    if (
      price !== undefined &&
      price.microUnits > 0 &&
      costPolicy !== undefined &&
      principal === undefined
    ) {
      return this.finish(
        startedAt,
        name,
        args,
        {
          ok: false,
          decision: "deny",
          truncated: false,
          outputBytes: 0,
          ...(piiSummary !== undefined ? { pii: piiSummary } : {}),
          errorCode: "PRINCIPAL_REQUIRED",
          errorMessage: `tool "${name}" is priced and cost budgeted per principal; supply a principal (or run in a session) so the charge can be attributed`,
        },
        zeroCtx,
        capabilityCtx,
        undefined,
        unchargedRateAudit(),
        deniedCostCtx(),
        delegationCtx,
      );
    }
    if (
      price !== undefined &&
      costPolicy !== undefined &&
      principal !== undefined &&
      costEstimate > 0
    ) {
      const dayLimit = costPolicy.maxMicroUnitsPerDay;
      const daySpent =
        dayLimit !== undefined
          ? this.accountant.daySpend(principal, this.now())
          : undefined;
      const sessionLimit = costPolicy.maxMicroUnitsPerSession;
      const sessionSpent =
        sessionLimit !== undefined && sessionId !== undefined
          ? this.accountant.sessionSpend(principal, sessionId)
          : undefined;
      const exhaustedWindow =
        dayLimit !== undefined && (daySpent as number) + costEstimate > dayLimit
          ? ("day" as const)
          : sessionLimit !== undefined &&
              sessionSpent !== undefined &&
              sessionSpent + costEstimate > sessionLimit
            ? ("session" as const)
            : undefined;
      if (exhaustedWindow !== undefined) {
        return this.finish(
          startedAt,
          name,
          args,
          {
            ok: false,
            decision: "deny",
            truncated: false,
            outputBytes: 0,
            ...(piiSummary !== undefined ? { pii: piiSummary } : {}),
            errorCode: "COST_BUDGET_EXHAUSTED",
            errorMessage:
              exhaustedWindow === "day"
                ? `principal cost budget exhausted for tool "${name}": ${daySpent} + ${costEstimate} micro-units would exceed the daily limit of ${dayLimit}`
                : `principal cost budget exhausted for tool "${name}": ${sessionSpent} + ${costEstimate} micro-units would exceed the session limit of ${sessionLimit}`,
          },
          zeroCtx,
          capabilityCtx,
          undefined,
          unchargedRateAudit(),
          deniedCostCtx(exhaustedWindow),
          delegationCtx,
        );
      }
    }

    // Gate 10: concurrency cap. Excess calls are denied, not queued,
    // so a burst cannot build up unbounded pending work.
    if (this.active >= this.maxConcurrent) {
      return this.finish(
        startedAt,
        name,
        args,
        {
          ok: false,
          decision: "deny",
          truncated: false,
          outputBytes: 0,
          ...(piiSummary !== undefined ? { pii: piiSummary } : {}),
          errorCode: "CONCURRENCY_LIMIT",
          errorMessage: `concurrency limit of ${this.maxConcurrent} reached`,
        },
        zeroCtx,
        capabilityCtx,
        undefined,
        unchargedRateAudit(),
        deniedCostCtx(),
        delegationCtx,
      );
    }

    const controller = new AbortController();
    // Caller cancellation forwards into the handler's signal; the
    // flag distinguishes it from the sandbox's own timeout abort.
    let callerCancelled = false;
    const onCallerAbort = (): void => {
      callerCancelled = true;
      controller.abort();
    };
    if (options.signal !== undefined) {
      if (options.signal.aborted) callerCancelled = true;
      else options.signal.addEventListener("abort", onCallerAbort, { once: true });
    }

    // Delegation admission re-check and share reservation,
    // synchronous with the budget/rate/cost reservations below:
    // a grant revoked or expired during the approval wait, or a
    // share consumed by a concurrent call since the gate-4 peek,
    // denies here by name and charges nothing.
    if (options.delegationId !== undefined) {
      const verdict = this.delegations.check(options.delegationId, {
        tool: name,
        args,
        costUnits,
        ...(principalSupplied && principal !== undefined ? { principal } : {}),
      });
      if (!verdict.allowed) {
        return this.finish(
          startedAt,
          name,
          args,
          {
            ok: false,
            decision: "deny",
            truncated: false,
            outputBytes: 0,
            ...(piiSummary !== undefined ? { pii: piiSummary } : {}),
            errorCode: verdict.errorCode,
            errorMessage: verdict.message,
          },
          zeroCtx,
          capabilityCtx,
          undefined,
          unchargedRateAudit(),
          deniedCostCtx(),
          { audit: verdict.audit },
        );
      }
      delegationCtx = {
        audit: this.delegations.auditFor(options.delegationId, true),
        reservation: this.delegations.reserve(options.delegationId, costUnits),
      };
    }

    // Reserve budget synchronously with the concurrency slot, before
    // any await, so concurrent calls cannot both pass the same quota.
    // Calls and cost are charged now (the handler is about to run);
    // bytes are reserved at the remaining allowance and settled to the
    // actual delivered byte count when the call completes.
    let effectiveMaxOutputBytes = maxOutputBytes;
    let byteReservation = 0;
    let bytesSettled = false;
    if (sessionState !== undefined) {
      sessionState.usedCalls += 1;
      sessionState.usedCostUnits += costUnits;
      if (sessionState.budget.maxOutputBytes !== undefined) {
        const remaining =
          sessionState.budget.maxOutputBytes -
          sessionState.usedOutputBytes -
          sessionState.reservedOutputBytes;
        byteReservation = Math.min(maxOutputBytes, Math.max(0, remaining));
        sessionState.reservedOutputBytes += byteReservation;
        effectiveMaxOutputBytes = byteReservation;
      }
    }
    // Charge rate-limit tokens now that every gate has admitted
    // the call, synchronously with the budget reservation above.
    let rateAudit: RateLimitAudit | undefined;
    if (rateApplies) {
      const chargeNowMs = this.now();
      rateAudit = {
        ...(principal !== undefined ? { principal } : {}),
        charged: true,
        ...(toolBucket !== undefined
          ? { toolTokensRemaining: toolBucket.consume(chargeNowMs) }
          : {}),
        ...(principalBucket !== undefined
          ? { principalTokensRemaining: principalBucket.consume(chargeNowMs) }
          : {}),
      };
      const stats = this.toolRateStats.get(name);
      if (stats !== undefined) stats.admitted += 1;
    }
    // Reserve the worst-case money charge synchronously with
    // the budget and token charges above, so concurrent calls
    // cannot both spend the last micro-unit of a window. It is
    // released in `finish` when the settled ledger charge lands
    // (and by the `finally` safety net if execution throws).
    let costReservation: CostReservation | undefined;
    if (
      price !== undefined &&
      costPolicy !== undefined &&
      principal !== undefined &&
      costEstimate > 0
    ) {
      costReservation = this.accountant.reserve(costEstimate, {
        ...(costPolicy.maxMicroUnitsPerDay !== undefined
          ? { dayKey: CostAccountant.dayWindowKey(principal, this.now()) }
          : {}),
        ...(costPolicy.maxMicroUnitsPerSession !== undefined &&
        sessionId !== undefined
          ? {
              sessionKey: CostAccountant.sessionWindowKey(principal, sessionId),
            }
          : {}),
      });
    }
    const costCtxFor = (deliveredBytes: number): CostFinishCtx | undefined => {
      if (price === undefined) return undefined;
      const amountMicroUnits = settledChargeMicroUnits(price, deliveredBytes);
      return {
        audit: {
          ...(principal !== undefined ? { principal } : {}),
          charged: true,
          amountMicroUnits,
          priceBasis: price.basis,
          unitMicroUnits: price.microUnits,
          ...(price.basis === "per-byte" ? { deliveredBytes } : {}),
        },
        ...(sessionId !== undefined ? { sessionId } : {}),
        ...(costReservation !== undefined ? { reservation: costReservation } : {}),
        ledger: {
          ...(principal !== undefined ? { principal } : {}),
          ...(sessionId !== undefined ? { sessionId } : {}),
          priceBasis: price.basis,
          unitMicroUnits: price.microUnits,
          ...(price.basis === "per-byte" ? { deliveredBytes } : {}),
          amountMicroUnits,
        },
      };
    };
    const settleBytes = (deliveredBytes: number): void => {
      if (sessionState !== undefined && !bytesSettled) {
        bytesSettled = true;
        sessionState.reservedOutputBytes -= byteReservation;
        sessionState.usedOutputBytes += deliveredBytes;
      }
    };
    const executedCtx = (deliveredBytes: number) =>
      sessionState !== undefined && sessionId !== undefined
        ? {
            sessionId,
            state: sessionState,
            charged: { calls: 1, outputBytes: deliveredBytes, costUnits },
          }
        : undefined;

    this.active += 1;
    try {
      const handlerStartedRealMs = Date.now();
      const handlerPromise = Promise.resolve().then(() =>
        tool.handler(args as Record<string, unknown>, {
          signal: controller.signal,
          tool: name,
          ...(sessionId !== undefined ? { sessionId } : {}),
          ...(principal !== undefined ? { principal } : {}),
          ...(options.delegationId !== undefined
            ? { delegationId: options.delegationId }
            : {}),
        }),
      );
      // A handler that settles after a timeout must not surface as an
      // unhandled rejection; the timeout verdict already stands.
      handlerPromise.catch(() => undefined);

      let timer: ReturnType<typeof setTimeout> | undefined;
      const timeoutPromise = new Promise<never>((_resolve, reject) => {
        timer = setTimeout(() => {
          controller.abort();
          reject(TIMEOUT_MARKER);
        }, timeoutMs);
      });
      const cancelPromise = new Promise<never>((_resolve, reject) => {
        if (options.signal === undefined) return;
        if (options.signal.aborted) reject(CANCELLED_MARKER);
        else {
          options.signal.addEventListener("abort", () => reject(CANCELLED_MARKER), {
            once: true,
          });
        }
      });
      // The losing side of the race must not surface later.
      timeoutPromise.catch(() => undefined);
      cancelPromise.catch(() => undefined);

      let raw: unknown;
      try {
        raw = await Promise.race([handlerPromise, timeoutPromise, cancelPromise]);
      } catch (err) {
        // The handler ran, so calls and cost stay charged; no bytes delivered.
        settleBytes(0);
        if (err === CANCELLED_MARKER) {
          return this.finish(
            startedAt,
            name,
            args,
            {
              ok: false,
              decision: "error",
              truncated: false,
              outputBytes: 0,
              ...(piiSummary !== undefined ? { pii: piiSummary } : {}),
              errorCode: "CANCELLED",
              errorMessage: `tool "${name}" was cancelled by the caller`,
            },
            executedCtx(0),
            capabilityCtx,
            undefined,
            rateAudit,
            costCtxFor(0),
            delegationCtx,
          );
        }
        if (err === TIMEOUT_MARKER) {
          return this.finish(
            startedAt,
            name,
            args,
            {
              ok: false,
              decision: "timeout",
              truncated: false,
              outputBytes: 0,
              ...(piiSummary !== undefined ? { pii: piiSummary } : {}),
              errorCode: "TIMEOUT",
              errorMessage: `tool "${name}" exceeded its ${timeoutMs}ms timeout`,
            },
            executedCtx(0),
            capabilityCtx,
            undefined,
            rateAudit,
            costCtxFor(0),
            delegationCtx,
          );
        }
        const code = err instanceof ToolError ? err.code : "TOOL_ERROR";
        const message = err instanceof Error ? err.message : String(err);
        return this.finish(
          startedAt,
          name,
          args,
          {
            ok: false,
            decision: "error",
            truncated: false,
            outputBytes: 0,
            ...(piiSummary !== undefined ? { pii: piiSummary } : {}),
            errorCode: code,
            errorMessage: message,
          },
          executedCtx(0),
          capabilityCtx,
          undefined,
          rateAudit,
          costCtxFor(0),
          delegationCtx,
        );
      } finally {
        if (timer !== undefined) clearTimeout(timer);
      }

      // Streaming handler: consume chunk by chunk with incremental
      // redaction and per-byte budget charging. The per-call
      // deadline runs from handler start, not from first chunk.
      if (isAsyncIterable(raw)) {
        return await this.consumeStream({
          startedAt,
          name,
          args,
          iterable: raw,
          effectiveMaxOutputBytes,
          timeoutMs,
          deadlineRealMs: handlerStartedRealMs + timeoutMs,
          controller,
          callerSignal: options.signal,
          isCallerCancelled: () => callerCancelled,
          onChunk: options.onChunk,
          quarantinePolicy: this.quarantinePolicyFor(name),
          piiSummary,
          settleBytes,
          executedCtx,
          capabilityCtx,
          rateAudit,
          costCtxFor,
          delegationCtx,
        });
      }

      // Serialize and bound the output. In a session the
      // effective cap is the remaining byte allowance, so delivered
      // bytes can never push the session over its byte budget.
      let text: string;
      if (typeof raw === "string") {
        text = raw;
      } else if (raw === undefined) {
        text = "";
      } else {
        try {
          text = JSON.stringify(raw) ?? "";
        } catch {
          settleBytes(0);
          return this.finish(
            startedAt,
            name,
            args,
            {
              ok: false,
              decision: "error",
              truncated: false,
              outputBytes: 0,
              ...(piiSummary !== undefined ? { pii: piiSummary } : {}),
              errorCode: "OUTPUT_NOT_SERIALIZABLE",
              errorMessage: `tool "${name}" returned output that is not JSON-serializable`,
            },
            executedCtx(0),
            capabilityCtx,
            undefined,
            rateAudit,
            costCtxFor(0),
            delegationCtx,
          );
        }
      }

      // Gate 12: redact before the output cap, so byte accounting
      // and truncation operate on the text actually delivered and
      // a secret can never survive in a truncated prefix.
      let outputRedactions: RedactionSummary | undefined;
      if (this.redactionModeFor(name) === "strict") {
        const scrubbed = redactSecrets(text);
        text = scrubbed.text;
        outputRedactions = scrubbed.summary;
      }

      // Gate 13: quarantine untrusted output after redaction and
      // before the cap, so the envelope/placeholder bytes are what
      // byte accounting and truncation operate on. A blocked
      // verdict withholds the payload: the placeholder is the
      // output, the decision is deny, and delivered bytes (the
      // placeholder) still charge the session.
      let quarantine: QuarantineSummary | undefined;
      const quarantinePolicy = this.quarantinePolicyFor(name);
      if (quarantinePolicy !== undefined) {
        const result = applyOutputQuarantine(text, name, quarantinePolicy);
        text = result.text;
        quarantine = result.summary;
      }

      const bytes = Buffer.from(text, "utf8");
      const outputBytes = bytes.length;
      let truncated = false;
      let output = text;
      if (outputBytes > effectiveMaxOutputBytes) {
        truncated = true;
        output = truncateToBytes(text, effectiveMaxOutputBytes);
      }
      const deliveredBytes = Buffer.byteLength(output, "utf8");
      settleBytes(deliveredBytes);

      if (quarantine?.verdict === "blocked") {
        return this.finish(
          startedAt,
          name,
          args,
          {
            ok: false,
            decision: "deny",
            output,
            truncated,
            outputBytes,
            ...(piiSummary !== undefined ? { pii: piiSummary } : {}),
            errorCode: "OUTPUT_QUARANTINED",
            errorMessage: `tool "${name}" output quarantined: ${quarantine.total} injection finding${quarantine.total === 1 ? "" : "s"} at or above ${quarantinePolicy?.blockOn ?? "high"} severity; payload withheld`,
            quarantine,
          },
          executedCtx(deliveredBytes),
          capabilityCtx,
          outputRedactions,
          rateAudit,
          costCtxFor(deliveredBytes),
          delegationCtx,
        );
      }

      return this.finish(
        startedAt,
        name,
        args,
        {
          ok: true,
          decision: "allow",
          output,
          truncated,
          outputBytes,
          ...(piiSummary !== undefined ? { pii: piiSummary } : {}),
          ...(quarantine !== undefined ? { quarantine } : {}),
        },
        executedCtx(deliveredBytes),
        capabilityCtx,
        outputRedactions,
        rateAudit,
        costCtxFor(deliveredBytes),
        delegationCtx,
      );
    } finally {
      // Safety net for unexpected throws: never leak a byte
      // reservation or a cost reservation.
      settleBytes(0);
      this.accountant.release(costReservation);
      this.delegations.settle(delegationCtx?.reservation);
      this.active -= 1;
      options.signal?.removeEventListener("abort", onCallerAbort);
    }
  }

  /**
   * Consume a streaming handler's `AsyncIterable<string>` under the
   * same gates the call already passed. Chunks accumulate in a raw
   * holdback; everything before the trailing risky suffix (see
   * `streamHoldFrom`) is redacted and delivered, so a credential
   * split across chunks is scrubbed whole. Delivered bytes charge
   * against the effective output cap (already tightened to the
   * session's remaining byte allowance): a slice that would cross
   * the cap is delivered up to the cap and the stream is then cut
   * off with `STREAM_BUDGET_EXHAUSTED` — landing exactly on the cap
   * at end-of-stream is success, landing on it with data still
   * pending is the cutoff. Timeout, caller cancellation, handler
   * error, a non-string chunk, and a throwing `onChunk` consumer
   * likewise close the iterator (`return()` is always called) and
   * report the delivered prefix in `output`, with delivered
   * chunks/bytes on the result and audit entry.
   */
  private async consumeStream(ctx: {
    startedAt: number;
    name: string;
    args: unknown;
    iterable: AsyncIterable<unknown>;
    effectiveMaxOutputBytes: number;
    timeoutMs: number;
    deadlineRealMs: number;
    controller: AbortController;
    callerSignal?: AbortSignal | undefined;
    isCallerCancelled: () => boolean;
    onChunk?: ((chunk: StreamChunk) => void | Promise<void>) | undefined;
    quarantinePolicy?: NormalizedOutputQuarantinePolicy | undefined;
    piiSummary?: PiiEgressSummary | undefined;
    settleBytes: (deliveredBytes: number) => void;
    executedCtx: (deliveredBytes: number) =>
      | {
          sessionId: string;
          state: SessionState;
          charged: { calls: number; outputBytes: number; costUnits: number };
        }
      | undefined;
    capabilityCtx?: { capabilities: ToolCapability[]; approval?: ApprovalAudit } | undefined;
    rateAudit?: RateLimitAudit | undefined;
    costCtxFor: (deliveredBytes: number) => CostFinishCtx | undefined;
    delegationCtx?: DelegationFinishCtx | undefined;
  }): Promise<ExecutionResult> {
    const iterator = ctx.iterable[Symbol.asyncIterator]();
    const strict = this.redactionModeFor(ctx.name) === "strict";
    const redactions = emptyRedactionSummary(strict ? "strict" : "off");
    let pending = "";
    const deliveredParts: string[] = [];
    let deliveredBytes = 0;
    let deliveredChunks = 0;
    let sourceChunks = 0;

    // Untrusted streams are buffered, never delivered chunk by
    // chunk: an injection split across chunks must be scanned
    // whole, and no raw slice may reach the consumer before the
    // verdict. The buffered text is quarantined here, at the one
    // exit every stream verdict funnels through, then truncated
    // to the cap like non-streaming output.
    const bufferedForQuarantine = ctx.quarantinePolicy?.trust === "untrusted";
    const finishStream = (
      partial: {
        ok: boolean;
        decision: Decision;
        truncated: boolean;
        errorCode?: string;
        errorMessage?: string;
      },
      cutoff?: StreamCutoff,
    ): ExecutionResult => {
      let output = deliveredParts.join("");
      let finalBytes = deliveredBytes;
      let finalChunks = deliveredChunks;
      let truncated = partial.truncated;
      let quarantine: QuarantineSummary | undefined;
      let verdict = partial;
      if (ctx.quarantinePolicy !== undefined) {
        const result = applyOutputQuarantine(output, ctx.name, ctx.quarantinePolicy);
        quarantine = result.summary;
        if (bufferedForQuarantine) {
          output = truncateToBytes(result.text, ctx.effectiveMaxOutputBytes);
          if (output.length < result.text.length) truncated = true;
          finalBytes = Buffer.byteLength(output, "utf8");
          finalChunks = output.length > 0 ? 1 : 0;
          if (quarantine.verdict === "blocked" && partial.ok) {
            verdict = {
              ok: false,
              decision: "deny",
              truncated,
              errorCode: "OUTPUT_QUARANTINED",
              errorMessage: `tool "${ctx.name}" output quarantined: ${quarantine.total} injection finding${quarantine.total === 1 ? "" : "s"} at or above ${ctx.quarantinePolicy.blockOn} severity; payload withheld`,
            };
          }
        }
      }
      ctx.settleBytes(finalBytes);
      return this.finish(
        ctx.startedAt,
        ctx.name,
        ctx.args,
        {
          ...verdict,
          truncated,
          output,
          outputBytes: finalBytes,
          ...(quarantine !== undefined ? { quarantine } : {}),
          ...(ctx.piiSummary !== undefined ? { pii: ctx.piiSummary } : {}),
          stream: {
            sourceChunks,
            deliveredChunks: finalChunks,
            deliveredBytes: finalBytes,
            ...(cutoff !== undefined ? { cutoff } : {}),
          },
        },
        ctx.executedCtx(finalBytes),
        ctx.capabilityCtx,
        redactions,
        ctx.rateAudit,
        ctx.costCtxFor(finalBytes),
        ctx.delegationCtx,
      );
    };
    // Race one awaitable step against the deadline and caller
    // cancellation. The losing side is silenced; the verdict stands.
    const raceDeadline = async <T>(step: Promise<T>): Promise<T> => {
      step.catch(() => undefined);
      const remainingMs = ctx.deadlineRealMs - Date.now();
      if (ctx.isCallerCancelled() || ctx.callerSignal?.aborted) throw CANCELLED_MARKER;
      if (remainingMs <= 0) throw TIMEOUT_MARKER;
      let timer: ReturnType<typeof setTimeout> | undefined;
      const timeout = new Promise<never>((_resolve, reject) => {
        timer = setTimeout(() => reject(TIMEOUT_MARKER), remainingMs);
      });
      timeout.catch(() => undefined);
      const cancelled = new Promise<never>((_resolve, reject) => {
        if (ctx.callerSignal === undefined) return;
        ctx.callerSignal.addEventListener("abort", () => reject(CANCELLED_MARKER), {
          once: true,
        });
      });
      cancelled.catch(() => undefined);
      try {
        return await Promise.race([step, timeout, cancelled]);
      } finally {
        if (timer !== undefined) clearTimeout(timer);
      }
    };
    const cutoffResult = async (
      cutoff: StreamCutoff,
      errorCode: string,
      errorMessage: string,
      decision: Decision = "error",
    ): Promise<ExecutionResult> => {
      ctx.controller.abort();
      await closeStreamIterator(iterator);
      return finishStream(
        { ok: false, decision, truncated: true, errorCode, errorMessage },
        cutoff,
      );
    };

    // Deliver one redacted slice, charging its bytes. Returns a
    // finished result when delivery itself ends the stream (budget
    // cutoff with data still pending, consumer error, timeout or
    // cancellation while the consumer applies backpressure).
    const deliver = async (
      text: string,
      morePending: boolean,
    ): Promise<ExecutionResult | undefined> => {
      if (text.length === 0) return undefined;
      const remaining = ctx.effectiveMaxOutputBytes - deliveredBytes;
      const slice = truncateToBytes(text, Math.max(0, remaining));
      const sliceBytes = Buffer.byteLength(slice, "utf8");
      const overCap = sliceBytes < Buffer.byteLength(text, "utf8");
      if (slice.length > 0) {
        deliveredParts.push(slice);
        deliveredBytes += sliceBytes;
        deliveredChunks += 1;
        if (ctx.onChunk !== undefined && !bufferedForQuarantine) {
          try {
            await raceDeadline(
              Promise.resolve().then(() =>
                ctx.onChunk?.({
                  index: deliveredChunks - 1,
                  text: slice,
                  bytes: sliceBytes,
                  cumulativeBytes: deliveredBytes,
                }),
              ),
            );
          } catch (err) {
            if (err === TIMEOUT_MARKER) {
              return cutoffResult(
                "timeout",
                "TIMEOUT",
                `tool "${ctx.name}" exceeded its ${ctx.timeoutMs}ms timeout`,
                "timeout",
              );
            }
            if (err === CANCELLED_MARKER) {
              return cutoffResult(
                "cancelled",
                "CANCELLED",
                `tool "${ctx.name}" was cancelled by the caller`,
              );
            }
            const message = err instanceof Error ? err.message : String(err);
            return cutoffResult(
              "error",
              "STREAM_CONSUMER_ERROR",
              `stream consumer for tool "${ctx.name}" failed (${message})`,
            );
          }
        }
      }
      if (overCap || (morePending && deliveredBytes >= ctx.effectiveMaxOutputBytes)) {
        return cutoffResult(
          "budget",
          "STREAM_BUDGET_EXHAUSTED",
          `tool "${ctx.name}" stream cut off: output budget of ${ctx.effectiveMaxOutputBytes} bytes exhausted after ${deliveredChunks} delivered chunk${deliveredChunks === 1 ? "" : "s"}`,
        );
      }
      return undefined;
    };

    // Redact and deliver everything in the holdback that is safe to
    // release. On the final flush the whole remainder goes.
    const flush = async (final: boolean): Promise<ExecutionResult | undefined> => {
      let deliverableEnd: number;
      if (final || !strict) {
        deliverableEnd = pending.length;
      } else {
        const { holdFrom, pem } = streamHoldFrom(pending);
        const windowFloor =
          pem && pending.length - holdFrom <= STREAM_PEM_HOLD_CAP_CHARS
            ? holdFrom
            : pending.length - STREAM_REDACTION_WINDOW_CHARS;
        deliverableEnd = Math.max(holdFrom, windowFloor, 0);
      }
      if (deliverableEnd <= 0) {
        // Nothing safe to release yet; but a full budget with data
        // still held is already the cutoff.
        if (!final && pending.length > 0 && deliveredBytes >= ctx.effectiveMaxOutputBytes) {
          return cutoffResult(
            "budget",
            "STREAM_BUDGET_EXHAUSTED",
            `tool "${ctx.name}" stream cut off: output budget of ${ctx.effectiveMaxOutputBytes} bytes exhausted after ${deliveredChunks} delivered chunk${deliveredChunks === 1 ? "" : "s"}`,
          );
        }
        return undefined;
      }
      const head = pending.slice(0, deliverableEnd);
      pending = pending.slice(deliverableEnd);
      let text = head;
      if (strict) {
        const scrubbed = redactSecrets(head);
        text = scrubbed.text;
        mergeRedactionSummaries(redactions, scrubbed.summary);
      }
      return deliver(text, pending.length > 0);
    };

    for (;;) {
      let step: IteratorResult<unknown>;
      try {
        step = await raceDeadline(
          Promise.resolve().then(() => iterator.next()),
        );
      } catch (err) {
        if (err === TIMEOUT_MARKER) {
          return cutoffResult(
            "timeout",
            "TIMEOUT",
            `tool "${ctx.name}" exceeded its ${ctx.timeoutMs}ms timeout`,
            "timeout",
          );
        }
        if (err === CANCELLED_MARKER) {
          return cutoffResult(
            "cancelled",
            "CANCELLED",
            `tool "${ctx.name}" was cancelled by the caller`,
          );
        }
        const code = err instanceof ToolError ? err.code : "TOOL_ERROR";
        const message = err instanceof Error ? err.message : String(err);
        return cutoffResult("error", code, message);
      }
      if (step.done) break;
      sourceChunks += 1;
      if (typeof step.value !== "string") {
        return cutoffResult(
          "error",
          "STREAM_CHUNK_NOT_STRING",
          `tool "${ctx.name}" yielded a non-string stream chunk (${typeof step.value})`,
        );
      }
      pending += step.value;
      const ended = await flush(false);
      if (ended !== undefined) return ended;
    }

    const ended = await flush(true);
    if (ended !== undefined) return ended;
    return finishStream({ ok: true, decision: "allow", truncated: false });
  }

  /**
   * Streaming consumption of one gated call: yields each delivered
   * slice as it clears redaction, then a final `done` event with
   * the `ExecutionResult`. Breaking out of the iteration cancels
   * the call (the handler's signal aborts, its iterator is closed,
   * and the audit entry records the cancellation with the bytes
   * delivered so far). A non-streaming handler yields its whole
   * output as a single chunk. All `execute` options apply;
   * `onChunk` is driven by the generator and must not be passed.
   */
  async *executeStream(
    name: string,
    args: unknown,
    options: ExecuteOptions = {},
  ): AsyncGenerator<StreamEvent> {
    const controller = new AbortController();
    const onCallerAbort = (): void => controller.abort();
    if (options.signal !== undefined) {
      if (options.signal.aborted) controller.abort();
      else options.signal.addEventListener("abort", onCallerAbort, { once: true });
    }
    const queue: StreamChunk[] = [];
    let yieldedChunks = 0;
    let notify: (() => void) | undefined;
    const wake = (): void => {
      const pending = notify;
      notify = undefined;
      pending?.();
    };
    let result: ExecutionResult | undefined;
    let settled = false;
    const execution = this.execute(name, args, {
      ...options,
      signal: controller.signal,
      onChunk: (chunk) => {
        queue.push(chunk);
        wake();
      },
    }).then((final) => {
      result = final;
      settled = true;
      wake();
      return final;
    });
    execution.catch(() => undefined);
    try {
      while (!settled || queue.length > 0) {
        if (queue.length === 0) {
          await new Promise<void>((resolve) => {
            notify = resolve;
          });
          continue;
        }
        const chunk = queue.shift() as StreamChunk;
        yieldedChunks += 1;
        yield { type: "chunk", chunk };
      }
      const final = result as ExecutionResult;
      // Non-streaming handler: surface its output as one chunk so
      // consumers see a uniform event shape.
      if (
        yieldedChunks === 0 &&
        (final.stream === undefined || final.quarantine?.trust === "untrusted") &&
        final.output !== undefined &&
        final.output.length > 0
      ) {
        yield {
          type: "chunk",
          chunk: {
            index: 0,
            text: final.output,
            bytes: Buffer.byteLength(final.output, "utf8"),
            cumulativeBytes: Buffer.byteLength(final.output, "utf8"),
          },
        };
      }
      yield { type: "done", result: final };
    } finally {
      options.signal?.removeEventListener("abort", onCallerAbort);
      if (!settled) {
        // Consumer broke out early: cancel and wait for the audit
        // entry to land before the generator closes.
        controller.abort();
        await execution.catch(() => undefined);
      }
    }
  }

  /**
   * Dry-run a batch of tool calls: the full pre-execution verdict
   * for each call, with zero side effects.
   *
   * Gates previewed, in the same order `execute` applies them:
   * allowlist, manifest pin, argument validation, capability policy,
   * rate limit (simulated token buckets, cloned from real state),
   * session existence, session budget (via the shared
   * `budgetExhaustion` verdict), and the per-principal cost
   * budget (simulated worst-case charges against settled plus
   * reserved spend). Handlers never run, the approver
   * is never consulted, no budget is charged, and no execution
   * audit entry is written; each verdict is recorded in the
   * separate plan audit log (`planAuditLog()`), marked
   * `kind: "plan"`.
   *
   * Budget simulation is cumulative across the batch and assumes
   * sequential execution with every approval granted: an `allow`
   * or `needs-approval` call consumes simulated calls/cost and
   * reserves its full effective output cap, so a later call that
   * would cross a limit previews as `BUDGET_EXHAUSTED` exactly as
   * it would if the earlier calls really ran and delivered their
   * caps. Denials consume nothing. Rate-limit simulation is
   * cumulative the same way: an `allow` or `needs-approval` call
   * spends a simulated token from each configured dimension, so a
   * batch that would burst past a bucket previews the excess as
   * `RATE_LIMITED` with its `retryAfterMs`; real buckets and their
   * counters are never touched.
   *
   * A plan is a snapshot, not a promise: session usage, policy
   * inputs, or concurrency can change before the batch really
   * runs, and an approver can still refuse a `needs-approval`
   * call. Concurrency is reported in the result, not folded into
   * verdicts (planning assumes the batch runs sequentially).
   */
  plan(calls: PlanCall[], options: PlanOptions = {}): PlanResult {
    if (!Array.isArray(calls)) {
      throw new ToolError("INVALID_PLAN", "plan calls must be an array");
    }
    // Simulated per-session counters, seeded from real usage plus
    // in-flight byte reservations; real state is never written.
    interface Simulated {
      state: SessionState;
      usedCalls: number;
      usedCostUnits: number;
      usedOutputBytes: number;
    }
    const simulated = new Map<string, Simulated>();
    const simulate = (sessionId: string, state: SessionState): Simulated => {
      let sim = simulated.get(sessionId);
      if (sim === undefined) {
        sim = {
          state,
          usedCalls: state.usedCalls,
          usedCostUnits: state.usedCostUnits,
          usedOutputBytes: state.usedOutputBytes + state.reservedOutputBytes,
        };
        simulated.set(sessionId, sim);
      }
      return sim;
    };
    const projectedOf = (sessionId: string, sim: Simulated): BudgetSnapshot => {
      const { budget } = sim.state;
      return {
        sessionId,
        usedCalls: sim.usedCalls,
        usedOutputBytes: sim.usedOutputBytes,
        usedCostUnits: sim.usedCostUnits,
        ...(budget.maxCalls !== undefined
          ? { remainingCalls: Math.max(0, budget.maxCalls - sim.usedCalls) }
          : {}),
        ...(budget.maxOutputBytes !== undefined
          ? { remainingOutputBytes: Math.max(0, budget.maxOutputBytes - sim.usedOutputBytes) }
          : {}),
        ...(budget.maxCostUnits !== undefined
          ? { remainingCostUnits: Math.max(0, budget.maxCostUnits - sim.usedCostUnits) }
          : {}),
      };
    };

    // Simulated rate-limit buckets, cloned from real state on first
    // touch (or seeded full when the real bucket does not exist
    // yet); real buckets are never charged or counted by planning.
    const simulatedBuckets = new Map<string, TokenBucket>();
    const simulateBucket = (
      key: string,
      real: TokenBucket | undefined,
      policy: NormalizedRateLimitPolicy,
    ): TokenBucket => {
      let sim = simulatedBuckets.get(key);
      if (sim === undefined) {
        sim = real !== undefined ? real.clone() : new TokenBucket(policy, this.now());
        simulatedBuckets.set(key, sim);
      }
      return sim;
    };

    // Simulated cost-budget spend per window key, seeded lazily
    // from settled-plus-reserved totals; the real ledger and
    // reservations are never written by planning.
    const simulatedCostSpend = new Map<string, number>();
    const simCostSpend = (key: string, seed: () => number): number => {
      let value = simulatedCostSpend.get(key);
      if (value === undefined) {
        value = seed();
        simulatedCostSpend.set(key, value);
      }
      return value;
    };

    const entries: PlanEntry[] = calls.map((call, index) => {
      const malformed =
        call === null ||
        typeof call !== "object" ||
        typeof call.tool !== "string" ||
        call.tool.length === 0 ||
        (call.maxOutputBytes !== undefined &&
          (!Number.isInteger(call.maxOutputBytes) || call.maxOutputBytes < 0));
      const toolName =
        call !== null && typeof call === "object" && typeof call.tool === "string"
          ? call.tool
          : "";
      const args = call !== null && typeof call === "object" ? call.args : undefined;
      const sessionId =
        call !== null && typeof call === "object" && call.sessionId !== undefined
          ? call.sessionId
          : options.sessionId;
      const mode = this.redactionModeFor(toolName);
      const redactions = emptyRedactionSummary(mode);
      const scrub = (text: string): string => {
        if (mode === "off") return text;
        const result = redactSecrets(text);
        mergeRedactionSummaries(redactions, result.summary);
        return result.text;
      };
      const zero: EstimatedBudget = { calls: 0, costUnits: 0, outputBytesCap: 0 };

      let verdict: PlanVerdict = "deny";
      let reason = "";
      let errorCode: string | undefined;
      let validationIssues: ValidationIssue[] | undefined;
      let capabilities: ToolCapability[] | undefined;
      let needsApproval = false;
      let approvalAvailable: boolean | undefined;
      let approvalQuorum: PlanEntry["approvalQuorum"];
      let budgetDimension: BudgetDimension | undefined;
      let estimated: EstimatedBudget = zero;
      let projectedBudget: BudgetSnapshot | undefined;
      let circuit: CircuitSnapshot | undefined;
      let manifest: ManifestAudit | undefined;
      let rateLimit: RateLimitAudit | undefined;
      let cost: CostAudit | undefined;
      let pii: PiiEgressSummary | undefined;

      const tool = malformed ? undefined : this.tools.get(toolName);
      if (malformed) {
        errorCode = "MALFORMED_CALL";
        reason = "plan entry must name a tool and carry a valid maxOutputBytes when set";
      } else if (tool === undefined) {
        errorCode = "TOOL_NOT_ALLOWED";
        reason = `tool "${toolName}" is not registered`;
      } else if (this.manifests.get(toolName)?.pending !== undefined) {
        // Drift is judged before validation, exactly as in
        // execute: the presented schema is not the approved one.
        // Estimated zero, approver not consulted.
        manifest = this.manifestAuditOf(toolName);
        capabilities = this.capabilityGateEnabled
          ? [...(tool.capabilities ?? ["destructive"])]
          : undefined;
        errorCode = "TOOL_MANIFEST_DRIFT";
        reason =
          `tool "${toolName}" manifest drift detected ` +
          `(changed: ${(manifest?.changedFields ?? []).join(", ")}); ` +
          `execution blocked until the new manifest is re-approved`;
      } else {
        manifest = this.manifestAuditOf(toolName);
        const issues = validate(args, tool.inputSchema);
        if (issues.length > 0) {
          errorCode = "INVALID_ARGUMENTS";
          reason = `arguments failed validation (${issues.length} issue${issues.length === 1 ? "" : "s"})`;
          validationIssues = issues.map((issue) => ({
            ...issue,
            path: scrub(issue.path),
            message: scrub(issue.message),
          }));
        } else {
          capabilities = this.capabilityGateEnabled
            ? [...(tool.capabilities ?? ["destructive"])]
            : undefined;
          // Circuit breaker preview: peek only, never claim the
          // half-open probe. An open breaker (or a probe already in
          // flight) denies exactly as execution would fail fast,
          // before capability/approval and budget. Retry estimates
          // stay per-attempt; the reason names the attempt ceiling.
          // PII egress preview: same scan execution runs at
          // gate 4. Block mode denies the plan entry; mask/audit
          // only attach the summary (planning never rewrites the
          // caller's arguments).
          const piiPolicy = this.piiPolicyFor(toolName);
          if (piiPolicy === "off") {
            pii = emptyPiiSummary("off");
          } else if (piiPolicy !== undefined) {
            pii = guardPiiEgress(args, piiPolicy).summary;
          }
          const breaker = this.breakers.get(toolName);
          circuit = breaker?.snapshot();
          const claim = breaker?.peek();
          const action = this.capabilityGateEnabled ? this.effectiveAction(tool) : "allow";
          if (claim !== undefined && !claim.allowed) {
            errorCode = "CIRCUIT_OPEN";
            reason = claim.probeInFlight
              ? `circuit breaker for tool "${toolName}" is half-open and its probe call is already in flight`
              : `circuit breaker for tool "${toolName}" is open; retry after ${claim.retryAfterMs ?? 0}ms`;
          } else if (pii?.verdict === "blocked") {
            errorCode = "PII_EGRESS_BLOCKED";
            reason =
              `tool "${toolName}" arguments carry ${pii.total} ` +
              `PII finding${pii.total === 1 ? "" : "s"}; ` +
              `blocked by the PII egress policy before execution`;
          } else if (action === "deny") {
            errorCode = "CAPABILITY_DENIED";
            reason = `tool "${toolName}" (${(tool.capabilities ?? ["destructive"]).join(", ")}) is denied by capability policy`;
          } else {
            needsApproval = action === "requireApproval";
            if (needsApproval) {
              approvalAvailable = this.approver !== undefined;
              const quorum = this.quorumFor(tool);
              if (quorum !== undefined) {
                approvalQuorum = {
                  required: quorum.required,
                  eligibleApprovers: [...quorum.approvers],
                  windowMs: quorum.windowMs ?? this.approvalTimeoutMs,
                };
              }
            }
            const costUnits = tool.costUnits ?? 1;
            const requestedCap =
              call.maxOutputBytes ?? tool.maxOutputBytes ?? this.defaultMaxOutputBytes;
            // Rate-limit preview, in execute's order: after
            // capability, before session/budget. Peek the simulated
            // buckets now; spend simulated tokens only if the call
            // reaches an allow / needs-approval verdict below, so a
            // budget denial previews uncharged exactly as it would
            // execute.
            const principalSupplied =
              call.principal !== undefined || options.principal !== undefined;
            const principal = principalSupplied
              ? normalizePrincipal(call.principal ?? options.principal)
              : normalizePrincipal(sessionId);
            const toolPolicy = this.toolRatePolicy(tool);
            const principalPolicy = this.rateLimitPolicy?.perPrincipal;
            const simToolBucket =
              toolPolicy !== undefined
                ? simulateBucket(
                    `tool:${toolName}`,
                    this.toolBuckets.get(toolName),
                    toolPolicy,
                  )
                : undefined;
            const simPrincipalBucket =
              principalPolicy !== undefined && principal !== undefined
                ? simulateBucket(
                    `principal:${principal}`,
                    this.principalBuckets.get(principal),
                    principalPolicy,
                  )
                : undefined;
            const rateApplies =
              simToolBucket !== undefined || principalPolicy !== undefined;
            const planNowMs = this.now();
            const toolPeek = simToolBucket?.peek(planNowMs);
            const principalPeek = simPrincipalBucket?.peek(planNowMs);
            const unchargedRate = (): RateLimitAudit => ({
              ...(principal !== undefined ? { principal } : {}),
              charged: false,
              ...(toolPeek !== undefined
                ? { toolTokensRemaining: toolPeek.tokensRemaining }
                : {}),
              ...(principalPeek !== undefined
                ? { principalTokensRemaining: principalPeek.tokensRemaining }
                : {}),
            });
            let rateDenied = false;
            if (principalSupplied && principal === undefined) {
              errorCode = "INVALID_PRINCIPAL";
              reason =
                "principal must be a non-empty string of at most 256 characters without control characters";
              if (rateApplies) rateLimit = unchargedRate();
              rateDenied = true;
            } else if (principalPolicy !== undefined && principal === undefined) {
              errorCode = "PRINCIPAL_REQUIRED";
              reason = `tool "${toolName}" is rate limited per principal; supply a principal (or run in a session) so the call can be attributed`;
              rateLimit = unchargedRate();
              rateDenied = true;
            } else if (
              (toolPeek !== undefined && !toolPeek.allowed) ||
              (principalPeek !== undefined && !principalPeek.allowed)
            ) {
              const toolRetry =
                toolPeek !== undefined && !toolPeek.allowed ? toolPeek.retryAfterMs : -1;
              const principalRetry =
                principalPeek !== undefined && !principalPeek.allowed
                  ? principalPeek.retryAfterMs
                  : -1;
              const limitedBy: RateLimitDimension =
                principalRetry > toolRetry ? "principal" : "tool";
              const retryAfterMs = Math.max(toolRetry, principalRetry);
              errorCode = "RATE_LIMITED";
              reason =
                limitedBy === "tool"
                  ? `tool "${toolName}" rate limit exceeded; retry after ${retryAfterMs}ms`
                  : `principal rate limit exceeded for tool "${toolName}"; retry after ${retryAfterMs}ms`;
              rateLimit = { ...unchargedRate(), limitedBy, retryAfterMs };
              rateDenied = true;
            }
            // Cost-budget preview, in execute's order: after the
            // session budget, judged on the worst-case charge at
            // the effective output cap. Simulated spend accumulates
            // only on allow / needs-approval verdicts, exactly as
            // the simulated budget and buckets do.
            const price = tool.price as NormalizedToolPrice | undefined;
            const costPolicy = this.costBudgetPolicy?.perPrincipal;
            const previewCost = (
              capBytes: number,
            ):
              | { denied: true; errorCode: string; reason: string; audit: CostAudit }
              | { denied: false; audit?: CostAudit } => {
              if (price === undefined) return { denied: false };
              const estimate = worstCaseChargeMicroUnits(price, capBytes);
              const base: CostAudit = {
                ...(principal !== undefined ? { principal } : {}),
                charged: false,
                amountMicroUnits: 0,
                priceBasis: price.basis,
                unitMicroUnits: price.microUnits,
              };
              if (
                price.microUnits > 0 &&
                costPolicy !== undefined &&
                principal === undefined
              ) {
                return {
                  denied: true,
                  errorCode: "PRINCIPAL_REQUIRED",
                  reason: `tool "${toolName}" is priced and cost budgeted per principal; supply a principal (or run in a session) so the charge can be attributed`,
                  audit: base,
                };
              }
              if (costPolicy === undefined || principal === undefined || estimate === 0) {
                return {
                  denied: false,
                  audit: { ...base, charged: true, amountMicroUnits: estimate },
                };
              }
              const nowMs = this.now();
              const dayLimit = costPolicy.maxMicroUnitsPerDay;
              const dayKey = CostAccountant.dayWindowKey(principal, nowMs);
              const daySpent =
                dayLimit !== undefined
                  ? simCostSpend(dayKey, () =>
                      this.accountant.daySpend(principal, nowMs),
                    )
                  : undefined;
              const sessionLimit = costPolicy.maxMicroUnitsPerSession;
              const sessionKey =
                sessionId !== undefined
                  ? CostAccountant.sessionWindowKey(principal, sessionId)
                  : undefined;
              const sessionSpent =
                sessionLimit !== undefined && sessionId !== undefined
                  ? simCostSpend(sessionKey as string, () =>
                      this.accountant.sessionSpend(principal, sessionId),
                    )
                  : undefined;
              const exhaustedWindow =
                dayLimit !== undefined && (daySpent as number) + estimate > dayLimit
                  ? ("day" as const)
                  : sessionLimit !== undefined &&
                      sessionSpent !== undefined &&
                      sessionSpent + estimate > sessionLimit
                    ? ("session" as const)
                    : undefined;
              const spendFields = {
                ...(dayLimit !== undefined
                  ? {
                      daySpentMicroUnits:
                        (daySpent as number) +
                        (exhaustedWindow === undefined ? estimate : 0),
                      dayLimitMicroUnits: dayLimit,
                    }
                  : {}),
                ...(sessionLimit !== undefined && sessionSpent !== undefined
                  ? {
                      sessionSpentMicroUnits:
                        sessionSpent + (exhaustedWindow === undefined ? estimate : 0),
                      sessionLimitMicroUnits: sessionLimit,
                    }
                  : {}),
              };
              if (exhaustedWindow !== undefined) {
                return {
                  denied: true,
                  errorCode: "COST_BUDGET_EXHAUSTED",
                  reason:
                    exhaustedWindow === "day"
                      ? `principal cost budget exhausted for tool "${toolName}": ${daySpent} + ${estimate} micro-units would exceed the daily limit of ${dayLimit}`
                      : `principal cost budget exhausted for tool "${toolName}": ${sessionSpent} + ${estimate} micro-units would exceed the session limit of ${sessionLimit}`,
                  audit: { ...base, exhaustedWindow, ...spendFields },
                };
              }
              if (dayLimit !== undefined) {
                simulatedCostSpend.set(dayKey, (daySpent as number) + estimate);
              }
              if (sessionLimit !== undefined && sessionKey !== undefined) {
                simulatedCostSpend.set(
                  sessionKey,
                  (sessionSpent as number) + estimate,
                );
              }
              return {
                denied: false,
                audit: {
                  ...base,
                  charged: true,
                  amountMicroUnits: estimate,
                  ...spendFields,
                },
              };
            };
            if (rateDenied) {
              // Verdict stays deny; estimated stays zero.
            } else if (sessionId !== undefined && !this.sessions.has(sessionId)) {
              errorCode = "SESSION_NOT_FOUND";
              reason = `session "${sessionId}" is not open`;
              if (rateApplies) rateLimit = unchargedRate();
            } else if (sessionId !== undefined) {
              const state = this.sessions.get(sessionId) as SessionState;
              const sim = simulate(sessionId, state);
              const exhaustion = this.budgetExhaustion(
                state.budget,
                sessionId,
                {
                  calls: sim.usedCalls,
                  costUnits: sim.usedCostUnits,
                  outputBytes: sim.usedOutputBytes,
                },
                costUnits,
              );
              if (exhaustion !== undefined) {
                errorCode = "BUDGET_EXHAUSTED";
                budgetDimension = exhaustion.dimension;
                reason = exhaustion.message;
                projectedBudget = projectedOf(sessionId, sim);
                if (rateApplies) rateLimit = unchargedRate();
              } else {
                const outputBytesCap =
                  state.budget.maxOutputBytes !== undefined
                    ? Math.min(
                        requestedCap,
                        Math.max(0, state.budget.maxOutputBytes - sim.usedOutputBytes),
                      )
                    : requestedCap;
                const costPreview = previewCost(outputBytesCap);
                if (costPreview.denied) {
                  errorCode = costPreview.errorCode;
                  reason = costPreview.reason;
                  cost = costPreview.audit;
                  projectedBudget = projectedOf(sessionId, sim);
                  if (rateApplies) rateLimit = unchargedRate();
                } else {
                cost = costPreview.audit;
                estimated = { calls: 1, costUnits, outputBytesCap };
                sim.usedCalls += 1;
                sim.usedCostUnits += costUnits;
                sim.usedOutputBytes += outputBytesCap;
                projectedBudget = projectedOf(sessionId, sim);
                verdict = needsApproval ? "needs-approval" : "allow";
                reason = needsApproval
                  ? `tool "${toolName}" requires approval before execution`
                  : `tool "${toolName}" would execute`;
                if (rateApplies) {
                  rateLimit = {
                    ...(principal !== undefined ? { principal } : {}),
                    charged: true,
                    ...(simToolBucket !== undefined
                      ? { toolTokensRemaining: simToolBucket.consume(planNowMs) }
                      : {}),
                    ...(simPrincipalBucket !== undefined
                      ? {
                          principalTokensRemaining:
                            simPrincipalBucket.consume(planNowMs),
                        }
                      : {}),
                  };
                }
                }
              }
            } else {
              const costPreview = previewCost(requestedCap);
              if (costPreview.denied) {
                errorCode = costPreview.errorCode;
                reason = costPreview.reason;
                cost = costPreview.audit;
                if (rateApplies) rateLimit = unchargedRate();
              } else {
              cost = costPreview.audit;
              estimated = { calls: 1, costUnits, outputBytesCap: requestedCap };
              verdict = needsApproval ? "needs-approval" : "allow";
              reason = needsApproval
                ? `tool "${toolName}" requires approval before execution`
                : `tool "${toolName}" would execute`;
              if (rateApplies) {
                rateLimit = {
                  ...(principal !== undefined ? { principal } : {}),
                  charged: true,
                  ...(simToolBucket !== undefined
                    ? { toolTokensRemaining: simToolBucket.consume(planNowMs) }
                    : {}),
                  ...(simPrincipalBucket !== undefined
                    ? {
                        principalTokensRemaining:
                          simPrincipalBucket.consume(planNowMs),
                      }
                    : {}),
                };
              }
              }
            }
            if (needsApproval && approvalQuorum !== undefined && verdict === "needs-approval") {
              reason += `; requires ${approvalQuorum.required}-of-${approvalQuorum.eligibleApprovers.length} quorum approval within ${approvalQuorum.windowMs}ms`;
            }
            if (needsApproval && approvalAvailable === false && verdict === "needs-approval") {
              reason += "; no approver is configured, so execution would fail closed with APPROVAL_UNAVAILABLE";
            }
          }
        }
      }

      const retryPolicy = (tool?.resilience as NormalizedResiliencePolicy | undefined)?.retry;
      if (verdict !== "deny" && retryPolicy !== undefined && retryPolicy.maxAttempts > 1) {
        reason += `; retry policy allows up to ${retryPolicy.maxAttempts} attempts, estimate is per attempt`;
      }
      if (verdict !== "deny" && circuit?.state === "half-open") {
        reason += "; circuit breaker is half-open, execution would be its probe call";
      }
      reason = scrub(reason);
      if (rateLimit?.principal !== undefined) {
        rateLimit = { ...rateLimit, principal: scrub(rateLimit.principal) };
      }
      if (cost?.principal !== undefined) {
        cost = { ...cost, principal: scrub(cost.principal) };
      }
      this.planSeq += 1;
      const auditEntry: PlanAuditEntry = {
        seq: this.planSeq,
        kind: "plan",
        timestamp: new Date(this.now()).toISOString(),
        tool: toolName,
        argsHash: hashArgs(args),
        verdict,
        ...(errorCode !== undefined ? { errorCode } : {}),
        ...(sessionId !== undefined ? { sessionId } : {}),
        ...(capabilities !== undefined ? { capabilities: [...capabilities] } : {}),
        estimated: { ...estimated },
        redactions: { ...redactions, byCategory: { ...redactions.byCategory } },
        ...(circuit !== undefined ? { circuit: { ...circuit } } : {}),
        ...(manifest !== undefined ? { manifest: copyManifestAudit(manifest) } : {}),
        ...(rateLimit !== undefined ? { rateLimit: { ...rateLimit } } : {}),
        ...(cost !== undefined ? { cost: { ...cost } } : {}),
        ...(pii !== undefined ? { pii: copyPiiSummary(pii) } : {}),
      };
      this.planAudit.push(auditEntry);
      while (this.planAudit.length > this.auditCapacity) this.planAudit.shift();

      return {
        index,
        tool: toolName,
        argsHash: auditEntry.argsHash,
        verdict,
        reason,
        ...(errorCode !== undefined ? { errorCode } : {}),
        ...(validationIssues !== undefined ? { validationIssues } : {}),
        ...(capabilities !== undefined ? { capabilities } : {}),
        needsApproval,
        ...(approvalAvailable !== undefined ? { approvalAvailable } : {}),
        ...(approvalQuorum !== undefined ? { approvalQuorum } : {}),
        ...(sessionId !== undefined ? { sessionId } : {}),
        ...(budgetDimension !== undefined ? { budgetDimension } : {}),
        estimated,
        ...(projectedBudget !== undefined ? { projectedBudget } : {}),
        auditSeq: auditEntry.seq,
        ...(circuit !== undefined ? { circuit: { ...circuit } } : {}),
        ...(manifest !== undefined ? { manifest: copyManifestAudit(manifest) } : {}),
        ...(rateLimit !== undefined ? { rateLimit: { ...rateLimit } } : {}),
        ...(cost !== undefined ? { cost: { ...cost } } : {}),
        ...(pii !== undefined ? { pii: copyPiiSummary(pii) } : {}),
      };
    });

    const summary = {
      total: entries.length,
      allow: entries.filter((entry) => entry.verdict === "allow").length,
      deny: entries.filter((entry) => entry.verdict === "deny").length,
      needsApproval: entries.filter((entry) => entry.verdict === "needs-approval").length,
      estimatedCalls: entries.reduce((sum, entry) => sum + entry.estimated.calls, 0),
      estimatedCostUnits: entries.reduce((sum, entry) => sum + entry.estimated.costUnits, 0),
      estimatedOutputBytesCap: entries.reduce(
        (sum, entry) => sum + entry.estimated.outputBytesCap,
        0,
      ),
    };
    return {
      entries,
      summary,
      sessions: [...simulated.entries()].map(([sessionId, sim]) => projectedOf(sessionId, sim)),
      concurrency: {
        active: this.active,
        maxConcurrent: this.maxConcurrent,
        saturated: this.active >= this.maxConcurrent,
      },
      plannedAt: new Date(this.now()).toISOString(),
    };
  }

  /**
   * Run a multi-step saga with compensation rollback: steps execute
   * sequentially through the full gate pipeline, and if one fails,
   * the completed steps are compensated in reverse order through
   * the same pipeline. See `saga.ts` for the exact semantics —
   * best-effort compensation by default, uncompensated steps
   * reported by name, `rollback-incomplete` never dressed up as
   * rolled back.
   */
  async executeSaga(steps: SagaStep[], options: SagaOptions = {}): Promise<SagaResult> {
    return executeSaga(this, steps, options);
  }
}
