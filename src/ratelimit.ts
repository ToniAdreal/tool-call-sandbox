import { ToolError } from "./sandbox.js";

/**
 * Per-tool and per-principal rate limiting: token buckets that bound
 * call *rate*, where session budgets bound aggregate *volume* and
 * the circuit breaker bounds failure-driven load.
 *
 * Two independent dimensions, either or both may be configured:
 * - per-tool: one bucket per tool, shared by every caller. This is
 *   the downstream-quota guard: a runaway agent loop hammering one
 *   tool is denied with `RATE_LIMITED` before the upstream API's
 *   own quota is blown in a single burst. Declared on the tool
 *   (`rateLimit`), or as a sandbox-wide default
 *   (`rateLimit.perTool`) that a tool may override or opt out of
 *   with `rateLimit: false`.
 * - per-principal: one bucket per caller identity
 *   (`rateLimit.perPrincipal`), shared across every tool that
 *   principal calls. The principal is caller-declared via the
 *   `principal` execute option (falling back to the session id);
 *   like approver identity it is not authenticated by the sandbox,
 *   so the caller's own auth layer must vouch for it. When a
 *   per-principal policy is configured and no identity is present,
 *   the call fails closed with `PRINCIPAL_REQUIRED` rather than
 *   silently sharing an anonymous bucket.
 *
 * A bucket starts full at `capacity` (the burst allowance) and
 * refills continuously at `refillPerSecond` tokens. One admitted
 * call costs exactly one token from each configured dimension.
 * Tokens are charged only on admitted calls, at the same
 * synchronous reservation point as the session budget and the
 * concurrency slot: manifest-drift, validation, capability /
 * approval, budget, and concurrency denials consume no tokens, and
 * a rate-limited call consumes no session budget. The denial names
 * the governing dimension and a `retryAfterMs` recomputed from the
 * injected clock, so a caller can schedule its retry exactly.
 *
 * Buckets are single-process in-memory state, like budgets and
 * breakers: a fleet of replicas needs its own coordination for a
 * global limit (see README honest boundaries).
 */

export interface RateLimitPolicy {
  /** Burst allowance: maximum tokens the bucket holds. Integer >= 1. */
  capacity: number;
  /** Continuous refill rate, tokens per second. Finite, > 0. */
  refillPerSecond: number;
}

/** Sandbox-wide rate-limit defaults, per dimension. */
export interface SandboxRateLimitPolicy {
  /** Default bucket for every tool; a tool's own `rateLimit` wins. */
  perTool?: RateLimitPolicy;
  /** Bucket per caller principal, across all tools. */
  perPrincipal?: RateLimitPolicy;
}

/** Rate-limit policy with validation applied, as stored. */
export interface NormalizedRateLimitPolicy {
  capacity: number;
  refillPerSecond: number;
}

export interface NormalizedSandboxRateLimitPolicy {
  perTool?: NormalizedRateLimitPolicy;
  perPrincipal?: NormalizedRateLimitPolicy;
}

/** Which bucket governed a rate-limit verdict. */
export type RateLimitDimension = "tool" | "principal";

/**
 * Rate-limit accounting recorded on the result and audit entry when
 * a policy applies to the call. `charged` is true only when tokens
 * were actually spent (the call was admitted past every gate);
 * denials carry `limitedBy` and the exact `retryAfterMs`.
 * Token counts are post-refill, post-charge when charged.
 */
export interface RateLimitAudit {
  /** Caller identity the principal bucket was keyed on, when known. */
  principal?: string;
  charged: boolean;
  /** Tokens left in the tool bucket, when a tool policy applies. */
  toolTokensRemaining?: number;
  /** Tokens left in the principal bucket, when a principal policy applies. */
  principalTokensRemaining?: number;
  /** Governing dimension, present on a RATE_LIMITED denial. */
  limitedBy?: RateLimitDimension;
  /** Milliseconds until one token is available; denial only. */
  retryAfterMs?: number;
}

/** One bucket's point-in-time state, for the rate-limit report. */
export interface RateLimitBucketSnapshot {
  capacity: number;
  refillPerSecond: number;
  /** Tokens available now (post-refill, fractional). */
  tokensRemaining: number;
  admitted: number;
  rejected: number;
}

/** Per-tool rate-limit accounting, for the rate-limit report. */
export interface ToolRateLimitReport {
  tool: string;
  /** Effective tool policy, or null when the tool is unlimited. */
  policy: NormalizedRateLimitPolicy | null;
  tokensRemaining?: number;
  /** Calls admitted past the rate gate for this tool. */
  admitted: number;
  /** Calls denied RATE_LIMITED while calling this tool (either dimension). */
  rejected: number;
}

/** Per-principal rate-limit accounting, for the rate-limit report. */
export interface PrincipalRateLimitReport {
  principal: string;
  policy: NormalizedRateLimitPolicy;
  tokensRemaining: number;
  admitted: number;
  /** Calls denied because this principal's bucket was empty. */
  rejected: number;
}

/** Whole-sandbox rate-limit report. */
export interface RateLimitReport {
  tools: ToolRateLimitReport[];
  principals: PrincipalRateLimitReport[];
  totalAdmitted: number;
  totalRejected: number;
}

const MAX_CAPACITY = 1_000_000;
const MAX_REFILL_PER_SECOND = 1_000_000;
/** Token counts within this of a whole token count as whole. */
const TOKEN_EPSILON = 1e-9;

function asRecord(
  value: unknown,
  where: string,
  code: string,
): Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new ToolError(code, `${where} must be an object`);
  }
  return value as Record<string, unknown>;
}

function checkFields(
  value: Record<string, unknown>,
  allowed: readonly string[],
  where: string,
  code: string,
): void {
  for (const key of Object.keys(value)) {
    if (!allowed.includes(key)) {
      throw new ToolError(code, `${where}: unknown field "${key}"`);
    }
  }
}

/**
 * Validate one bucket policy. Fail-closed: unknown fields, a
 * non-integer or out-of-range capacity, and a non-positive refill
 * rate all throw rather than being clamped into a limit the
 * operator did not declare.
 */
export function normalizeRateLimitPolicy(
  policy: RateLimitPolicy,
  where: string,
  code: string,
): NormalizedRateLimitPolicy {
  const raw = asRecord(policy, where, code);
  checkFields(raw, ["capacity", "refillPerSecond"], where, code);
  const capacity = raw["capacity"];
  const refillPerSecond = raw["refillPerSecond"];
  if (
    !Number.isInteger(capacity) ||
    (capacity as number) < 1 ||
    (capacity as number) > MAX_CAPACITY
  ) {
    throw new ToolError(
      code,
      `${where}.capacity must be an integer between 1 and ${MAX_CAPACITY}`,
    );
  }
  if (
    !Number.isFinite(refillPerSecond) ||
    (refillPerSecond as number) <= 0 ||
    (refillPerSecond as number) > MAX_REFILL_PER_SECOND
  ) {
    throw new ToolError(
      code,
      `${where}.refillPerSecond must be a finite number > 0 and <= ${MAX_REFILL_PER_SECOND}`,
    );
  }
  return {
    capacity: capacity as number,
    refillPerSecond: refillPerSecond as number,
  };
}

/**
 * Validate a tool's `rateLimit` declaration: a policy, `false` to
 * opt out of the sandbox per-tool default, or undefined to inherit
 * it. Throws `INVALID_TOOL` on anything else.
 */
export function normalizeToolRateLimit(
  policy: RateLimitPolicy | false | undefined,
  toolName: string,
): NormalizedRateLimitPolicy | false | undefined {
  if (policy === undefined || policy === false) return policy;
  return normalizeRateLimitPolicy(policy, `tool "${toolName}" rateLimit`, "INVALID_TOOL");
}

/** Validate the sandbox-wide `rateLimit` option. Throws `INVALID_OPTION`. */
export function normalizeSandboxRateLimit(
  policy: SandboxRateLimitPolicy | undefined,
): NormalizedSandboxRateLimitPolicy | undefined {
  if (policy === undefined) return undefined;
  const raw = asRecord(policy, "rateLimit", "INVALID_OPTION");
  checkFields(raw, ["perTool", "perPrincipal"], "rateLimit", "INVALID_OPTION");
  if (raw["perTool"] === undefined && raw["perPrincipal"] === undefined) {
    throw new ToolError(
      "INVALID_OPTION",
      "rateLimit must declare perTool and/or perPrincipal",
    );
  }
  return {
    ...(raw["perTool"] !== undefined
      ? {
          perTool: normalizeRateLimitPolicy(
            raw["perTool"] as RateLimitPolicy,
            "rateLimit.perTool",
            "INVALID_OPTION",
          ),
        }
      : {}),
    ...(raw["perPrincipal"] !== undefined
      ? {
          perPrincipal: normalizeRateLimitPolicy(
            raw["perPrincipal"] as RateLimitPolicy,
            "rateLimit.perPrincipal",
            "INVALID_OPTION",
          ),
        }
      : {}),
  };
}

/**
 * Normalize a caller-declared principal identity: trimmed, non-empty,
 * bounded length, no control characters. Returns undefined when the
 * value is absent or malformed, so callers can fail closed.
 * Case is preserved: principal ids are exact identities, unlike
 * approver names.
 */
export function normalizePrincipal(value: unknown): string | undefined {
  if (typeof value !== "string") return undefined;
  const trimmed = value.trim();
  if (trimmed.length === 0 || trimmed.length > 256) return undefined;
  for (const ch of trimmed) {
    const code = ch.codePointAt(0) as number;
    if (code < 0x20 || code === 0x7f) return undefined;
  }
  return trimmed;
}

export interface TokenBucketPeek {
  allowed: boolean;
  /** Tokens available now (post-refill, before any charge). */
  tokensRemaining: number;
  /** Milliseconds until one whole token is available; 0 when allowed. */
  retryAfterMs: number;
}

/**
 * One token bucket. Time comes from the caller (the sandbox's
 * injected clock) so verdicts are deterministic and `retryAfterMs`
 * recomputes exactly. All transitions are synchronous; a peek and
 * the matching consume in the same synchronous step are atomic with
 * respect to other calls in the process.
 */
export class TokenBucket {
  private tokens: number;
  private updatedAtMs: number;
  private admittedCount = 0;
  private rejectedCount = 0;

  constructor(
    readonly policy: NormalizedRateLimitPolicy,
    nowMs: number,
  ) {
    this.tokens = policy.capacity;
    this.updatedAtMs = nowMs;
  }

  private refill(nowMs: number): void {
    if (nowMs <= this.updatedAtMs) return;
    const elapsedMs = nowMs - this.updatedAtMs;
    this.tokens = Math.min(
      this.policy.capacity,
      this.tokens + (elapsedMs / 1_000) * this.policy.refillPerSecond,
    );
    this.updatedAtMs = nowMs;
  }

  /** Would one token be available now? Never charges. */
  peek(nowMs: number): TokenBucketPeek {
    this.refill(nowMs);
    if (this.tokens >= 1 - TOKEN_EPSILON) {
      return { allowed: true, tokensRemaining: this.tokens, retryAfterMs: 0 };
    }
    const deficit = 1 - this.tokens;
    return {
      allowed: false,
      tokensRemaining: this.tokens,
      retryAfterMs: Math.ceil((deficit / this.policy.refillPerSecond) * 1_000),
    };
  }

  /**
   * Charge one token. Call only after a same-step peek allowed it;
   * returns tokens remaining after the charge.
   */
  consume(nowMs: number): number {
    this.refill(nowMs);
    this.tokens = Math.max(0, this.tokens - 1);
    this.admittedCount += 1;
    return this.tokens;
  }

  /** Record a denial this bucket governed (execution path only). */
  noteRejected(): void {
    this.rejectedCount += 1;
  }

  get admitted(): number {
    return this.admittedCount;
  }

  get rejected(): number {
    return this.rejectedCount;
  }

  snapshot(nowMs: number): RateLimitBucketSnapshot {
    this.refill(nowMs);
    return {
      capacity: this.policy.capacity,
      refillPerSecond: this.policy.refillPerSecond,
      tokensRemaining: this.tokens,
      admitted: this.admittedCount,
      rejected: this.rejectedCount,
    };
  }

  /** Independent copy with the same state, for dry-run simulation. */
  clone(): TokenBucket {
    const copy = new TokenBucket(this.policy, this.updatedAtMs);
    copy.tokens = this.tokens;
    copy.admittedCount = this.admittedCount;
    copy.rejectedCount = this.rejectedCount;
    return copy;
  }
}
