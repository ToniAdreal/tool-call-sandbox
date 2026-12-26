import { ToolError } from "./sandbox.js";

/**
 * Per-tool resilience: retry with exponential backoff, and a circuit
 * breaker. Both are opt-in per tool; a tool that declares neither
 * executes exactly once, as before.
 *
 * Retry safety rule: retrying re-runs the handler, so it is only
 * accepted for tools that declare `idempotent: true`. Registration
 * refuses a retry policy with `maxAttempts > 1` on a tool that does
 * not make that declaration — the sandbox cannot verify idempotency,
 * but it can refuse to retry silently on an undeclared tool.
 *
 * Every attempt is a full gated execution (allowlist, validation,
 * capability/approval, session budget, concurrency, timeout,
 * redaction, output cap) with its own audit entry and its own budget
 * charge. Gate denials are never retried; only handler errors and
 * timeouts are. The concurrency slot is released during backoff.
 *
 * The circuit breaker counts consecutive handler failures (errors
 * and timeouts, per attempt). Gate denials neither trip nor reset
 * it. At the threshold it opens and calls fail fast with
 * `CIRCUIT_OPEN` — no handler, no budget charge, no approval ask.
 * After `resetTimeoutMs` it is half-open: exactly one probe call is
 * admitted (concurrent calls still fail fast); probe success closes
 * the breaker, probe failure re-opens it for another window. A probe
 * that is denied by a later gate (approval, budget, concurrency)
 * does not consume the probe slot, because the downstream was never
 * actually tested.
 */

export interface RetryPolicy {
  /** Total attempts including the first. Default 3, range 1-10. */
  maxAttempts?: number;
  /** Delay before the first retry, in milliseconds. Default 100. */
  initialDelayMs?: number;
  /** Upper bound on any single backoff delay. Default 5,000. */
  maxDelayMs?: number;
  /** Growth factor per retry. Default 2, range 1-10. */
  backoffMultiplier?: number;
  /**
   * `full` (default): actual delay is uniform in [0, capped delay],
   * which spreads retries from many callers. `none`: exact delay.
   */
  jitter?: "full" | "none";
  /**
   * When set, only these error codes are retried (`"TIMEOUT"` covers
   * timeouts). When omitted, every handler error and timeout is
   * retried except `OUTPUT_NOT_SERIALIZABLE`, which is deterministic.
   */
  retryableErrorCodes?: string[];
}

export interface CircuitBreakerPolicy {
  /** Consecutive handler failures that open the breaker. Default 5. */
  failureThreshold?: number;
  /** How long the breaker stays open before a probe. Default 30,000. */
  resetTimeoutMs?: number;
}

export interface ResiliencePolicy {
  retry?: RetryPolicy;
  circuitBreaker?: CircuitBreakerPolicy;
}

/** Retry policy with every default resolved, as stored at registration. */
export interface NormalizedRetryPolicy {
  maxAttempts: number;
  initialDelayMs: number;
  maxDelayMs: number;
  backoffMultiplier: number;
  jitter: "full" | "none";
  retryableErrorCodes?: string[];
}

export interface NormalizedCircuitBreakerPolicy {
  failureThreshold: number;
  resetTimeoutMs: number;
}

export interface NormalizedResiliencePolicy {
  retry?: NormalizedRetryPolicy;
  circuitBreaker?: NormalizedCircuitBreakerPolicy;
}

export type CircuitState = "closed" | "open" | "half-open";

export interface CircuitSnapshot {
  tool: string;
  state: CircuitState;
  consecutiveFailures: number;
  failureThreshold: number;
  resetTimeoutMs: number;
  /** ISO time the breaker last opened; present while open/half-open. */
  openedAt?: string;
  /** Milliseconds until a probe is admitted; present while open. */
  retryAfterMs?: number;
  /** True while the single half-open probe call is in flight. */
  probeInFlight: boolean;
}

/** Per-attempt resilience record written on the audit entry. */
export interface ResilienceAudit {
  /** 1-based attempt number; 0 for a CIRCUIT_OPEN fail-fast denial. */
  attempt: number;
  maxAttempts: number;
  /** Breaker state after this attempt settled, when a breaker exists. */
  circuitState?: CircuitState;
}

export type ResilienceStopReason =
  | "attempts-exhausted"
  | "non-retryable"
  | "circuit-open"
  | "backoff-error";

/** Resilience summary attached to the final result of a resilient call. */
export interface ResilienceReport {
  /**
   * Attempts made through the gate pipeline: 0 when the breaker
   * failed fast; a final gate denial (e.g. budget exhausted before
   * a retry) counts as an attempt that never reached the handler.
   */
  attempts: number;
  /** Backoff delays waited between attempts, in order. */
  delaysMs: number[];
  /** Why retrying stopped; present only when a retry policy ran and the call did not succeed. */
  stoppedReason?: ResilienceStopReason;
  /** Breaker snapshot after the call settled, when a breaker exists. */
  circuit?: CircuitSnapshot;
}

function invalid(toolName: string, message: string): ToolError {
  return new ToolError("INVALID_TOOL", `tool "${toolName}" resilience: ${message}`);
}

function checkFields(
  toolName: string,
  value: Record<string, unknown>,
  allowed: readonly string[],
  where: string,
): void {
  for (const key of Object.keys(value)) {
    if (!allowed.includes(key)) {
      throw invalid(toolName, `unknown ${where} field "${key}"`);
    }
  }
}

function asRecord(toolName: string, value: unknown, where: string): Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw invalid(toolName, `${where} must be an object`);
  }
  return value as Record<string, unknown>;
}

/**
 * Validate and normalize a tool's resilience declaration at
 * registration. Returns undefined when no policy is declared.
 * Throws `INVALID_TOOL` on any malformed field, and on a retry
 * policy for a tool that does not declare itself idempotent.
 */
export function normalizeResilience(
  policy: ResiliencePolicy | undefined,
  toolName: string,
  idempotent: boolean | undefined,
): NormalizedResiliencePolicy | undefined {
  if (policy === undefined) return undefined;
  const root = asRecord(toolName, policy, "resilience");
  checkFields(toolName, root, ["retry", "circuitBreaker"], "resilience");
  if (root["retry"] === undefined && root["circuitBreaker"] === undefined) {
    throw invalid(toolName, "must declare retry and/or circuitBreaker");
  }

  let retry: NormalizedRetryPolicy | undefined;
  if (root["retry"] !== undefined) {
    const raw = asRecord(toolName, root["retry"], "retry");
    checkFields(
      toolName,
      raw,
      ["maxAttempts", "initialDelayMs", "maxDelayMs", "backoffMultiplier", "jitter", "retryableErrorCodes"],
      "retry",
    );
    const maxAttempts = raw["maxAttempts"] ?? 3;
    const initialDelayMs = raw["initialDelayMs"] ?? 100;
    const maxDelayMs = raw["maxDelayMs"] ?? 5_000;
    const backoffMultiplier = raw["backoffMultiplier"] ?? 2;
    const jitter = raw["jitter"] ?? "full";
    if (!Number.isInteger(maxAttempts) || (maxAttempts as number) < 1 || (maxAttempts as number) > 10) {
      throw invalid(toolName, "retry.maxAttempts must be an integer between 1 and 10");
    }
    if (!Number.isFinite(initialDelayMs) || (initialDelayMs as number) < 0) {
      throw invalid(toolName, "retry.initialDelayMs must be a finite number >= 0");
    }
    if (!Number.isFinite(maxDelayMs) || (maxDelayMs as number) < 0) {
      throw invalid(toolName, "retry.maxDelayMs must be a finite number >= 0");
    }
    if (
      !Number.isFinite(backoffMultiplier) ||
      (backoffMultiplier as number) < 1 ||
      (backoffMultiplier as number) > 10
    ) {
      throw invalid(toolName, "retry.backoffMultiplier must be between 1 and 10");
    }
    if (jitter !== "full" && jitter !== "none") {
      throw invalid(toolName, 'retry.jitter must be "full" or "none"');
    }
    let retryableErrorCodes: string[] | undefined;
    if (raw["retryableErrorCodes"] !== undefined) {
      const codes = raw["retryableErrorCodes"];
      if (
        !Array.isArray(codes) ||
        codes.length === 0 ||
        codes.some((code) => typeof code !== "string" || code.length === 0)
      ) {
        throw invalid(
          toolName,
          "retry.retryableErrorCodes must be a non-empty array of non-empty strings",
        );
      }
      retryableErrorCodes = [...new Set(codes as string[])];
    }
    if ((maxAttempts as number) > 1 && idempotent !== true) {
      throw invalid(
        toolName,
        "retry with maxAttempts > 1 requires the tool to declare idempotent: true",
      );
    }
    retry = {
      maxAttempts: maxAttempts as number,
      initialDelayMs: initialDelayMs as number,
      maxDelayMs: maxDelayMs as number,
      backoffMultiplier: backoffMultiplier as number,
      jitter: jitter as "full" | "none",
      ...(retryableErrorCodes !== undefined ? { retryableErrorCodes } : {}),
    };
  }

  let circuitBreaker: NormalizedCircuitBreakerPolicy | undefined;
  if (root["circuitBreaker"] !== undefined) {
    const raw = asRecord(toolName, root["circuitBreaker"], "circuitBreaker");
    checkFields(toolName, raw, ["failureThreshold", "resetTimeoutMs"], "circuitBreaker");
    const failureThreshold = raw["failureThreshold"] ?? 5;
    const resetTimeoutMs = raw["resetTimeoutMs"] ?? 30_000;
    if (!Number.isInteger(failureThreshold) || (failureThreshold as number) < 1) {
      throw invalid(toolName, "circuitBreaker.failureThreshold must be an integer >= 1");
    }
    if (!Number.isFinite(resetTimeoutMs) || (resetTimeoutMs as number) <= 0) {
      throw invalid(toolName, "circuitBreaker.resetTimeoutMs must be a finite number > 0");
    }
    circuitBreaker = {
      failureThreshold: failureThreshold as number,
      resetTimeoutMs: resetTimeoutMs as number,
    };
  }

  return {
    ...(retry !== undefined ? { retry } : {}),
    ...(circuitBreaker !== undefined ? { circuitBreaker } : {}),
  };
}

/**
 * Backoff before retry number `retryIndex` (1 for the first retry):
 * `min(maxDelayMs, initialDelayMs * multiplier^(retryIndex-1))`,
 * with full jitter drawn uniformly from [0, cap] when enabled.
 */
export function backoffDelayMs(
  retry: NormalizedRetryPolicy,
  retryIndex: number,
  random: () => number,
): number {
  const cap = Math.min(
    retry.maxDelayMs,
    retry.initialDelayMs * retry.backoffMultiplier ** (retryIndex - 1),
  );
  if (retry.jitter === "none") return Math.round(cap);
  const draw = Math.min(1, Math.max(0, random()));
  return Math.round(draw * cap);
}

/** Whether a settled attempt outcome may be retried under the policy. */
export function isRetryable(
  outcome: { decision: string; errorCode?: string },
  retry: NormalizedRetryPolicy,
): boolean {
  if (outcome.decision !== "error" && outcome.decision !== "timeout") return false;
  if (retry.retryableErrorCodes !== undefined) {
    return outcome.errorCode !== undefined && retry.retryableErrorCodes.includes(outcome.errorCode);
  }
  return outcome.errorCode !== "OUTPUT_NOT_SERIALIZABLE";
}

export interface CircuitClaim {
  allowed: boolean;
  /** True when this call is the single half-open probe. */
  probe: boolean;
  /** Milliseconds until a probe slot opens; present when denied while open. */
  retryAfterMs?: number;
  /** True when denied because another probe is already in flight. */
  probeInFlight?: boolean;
}

/**
 * One tool's circuit breaker. Time comes from the injected clock so
 * tests (and the sandbox's deterministic `now`) control the window.
 * All transitions are synchronous; claims are atomic with respect to
 * other calls in the same process.
 */
export class CircuitBreaker {
  private state: "closed" | "open" = "closed";
  private consecutiveFailures = 0;
  private openedAtMs: number | undefined;
  private probeInFlight = false;

  constructor(
    private readonly tool: string,
    private readonly policy: NormalizedCircuitBreakerPolicy,
    private readonly now: () => number,
  ) {}

  private derivedState(): CircuitState {
    if (this.state === "closed") return "closed";
    const elapsed = this.now() - (this.openedAtMs ?? 0);
    return elapsed >= this.policy.resetTimeoutMs ? "half-open" : "open";
  }

  /** Would a call be admitted right now? Never consumes the probe slot. */
  peek(): CircuitClaim {
    const state = this.derivedState();
    if (state === "closed") return { allowed: true, probe: false };
    if (state === "open") {
      const retryAfterMs = Math.max(
        0,
        this.policy.resetTimeoutMs - (this.now() - (this.openedAtMs ?? 0)),
      );
      return { allowed: false, probe: false, retryAfterMs };
    }
    if (this.probeInFlight) return { allowed: false, probe: false, probeInFlight: true };
    return { allowed: true, probe: true };
  }

  /** Admit a call, claiming the probe slot when half-open. */
  claim(): CircuitClaim {
    const claim = this.peek();
    if (claim.allowed && claim.probe) this.probeInFlight = true;
    return claim;
  }

  /** Handler success: close the breaker and clear the failure count. */
  recordSuccess(): void {
    this.state = "closed";
    this.consecutiveFailures = 0;
    this.openedAtMs = undefined;
    this.probeInFlight = false;
  }

  /**
   * Handler failure (error or timeout). A failed probe re-opens the
   * breaker for a fresh window; in closed state the breaker opens
   * when consecutive failures reach the threshold.
   */
  recordFailure(): void {
    const wasProbe = this.state === "open";
    this.consecutiveFailures += 1;
    this.probeInFlight = false;
    if (wasProbe || this.consecutiveFailures >= this.policy.failureThreshold) {
      this.state = "open";
      this.openedAtMs = this.now();
    }
  }

  /**
   * The admitted call never reached the handler (a later gate denied
   * it), so the downstream was not tested: free the probe slot
   * without counting a failure or extending the open window.
   */
  releaseProbe(): void {
    this.probeInFlight = false;
  }

  /** Manual reset to closed, clearing failures and any probe claim. */
  reset(): void {
    this.recordSuccess();
  }

  snapshot(): CircuitSnapshot {
    const state = this.derivedState();
    return {
      tool: this.tool,
      state,
      consecutiveFailures: this.consecutiveFailures,
      failureThreshold: this.policy.failureThreshold,
      resetTimeoutMs: this.policy.resetTimeoutMs,
      ...(this.openedAtMs !== undefined
        ? { openedAt: new Date(this.openedAtMs).toISOString() }
        : {}),
      ...(state === "open"
        ? {
            retryAfterMs: Math.max(
              0,
              this.policy.resetTimeoutMs - (this.now() - (this.openedAtMs ?? 0)),
            ),
          }
        : {}),
      probeInFlight: this.probeInFlight,
    };
  }
}
