import { ToolError, type ExecutionResult, type ToolCallSandbox } from "./sandbox.js";

/**
 * Saga compensation rollback for multi-step agent workflows.
 *
 * An agent task is rarely one tool call: reserve inventory, charge a
 * card, book shipping. If step three fails, steps one and two have
 * already changed the world, and "the model will figure it out" is
 * not a rollback strategy. `executeSaga` runs steps sequentially
 * through the sandbox (every gate and audit entry applies, forward
 * and compensating alike); when a step does not succeed, the
 * completed steps are compensated in reverse order — the classic
 * saga pattern, with the sandbox as the execution substrate.
 *
 * Honest semantics:
 * - A step "fails" when its `ExecutionResult.ok` is false: handler
 *   error, timeout, and every gate denial (allowlist, validation,
 *   capability, budget, concurrency) all trigger rollback. The
 *   failing step itself is never compensated: it did not complete.
 * - Compensation is best-effort by default: a failed compensation
 *   does not stop the remaining ones, because undoing two of three
 *   steps beats undoing one. `compensation: "stop"` opts into
 *   halting at the first compensation failure.
 * - A completed step with no declared compensation cannot be undone
 *   by the saga. That is reported by name and makes the outcome
 *   `rollback-incomplete` — never silently treated as rolled back.
 * - Compensation calls go through `execute`, so a compensation can
 *   itself be denied by policy or budget; that surfaces as a failed
 *   compensation with the gate's error code, not as a crash.
 * - This is compensation, not atomicity: intermediate states are
 *   visible to the world while the saga runs, and a process crash
 *   mid-saga leaves whatever was done done. Durable saga state
 *   belongs in the caller's own store; the audit log records every
 *   forward and compensating call either way.
 */

/** How to undo one step: a compensating tool call. */
export interface Compensation {
  tool: string;
  /** Fixed compensation arguments. Mutually exclusive with `argsFrom`. */
  args?: unknown;
  /**
   * Derive compensation arguments from the completed step's result
   * (e.g. the reservation id in its output). Throwing counts as a
   * failed compensation; the remaining compensations still run in
   * the default mode.
   */
  argsFrom?: (stepResult: ExecutionResult) => unknown;
}

/** One saga step: a forward call and how to undo it. */
export interface SagaStep {
  /** Optional human label; defaults to the tool name in reports. */
  name?: string;
  tool: string;
  args: unknown;
  timeoutMs?: number;
  maxOutputBytes?: number;
  /** Omit only for steps that genuinely cannot be undone. */
  compensate?: Compensation;
}

export interface SagaOptions {
  /** Session every forward and compensating call runs in. */
  sessionId?: string;
  /**
   * `continue` (default): attempt every compensation even if one
   * fails. `stop`: halt rollback at the first failed compensation,
   * leaving later (earlier-step) compensations unattempted.
   */
  compensation?: "continue" | "stop";
}

export type SagaStatus = "completed" | "rolled-back" | "rollback-incomplete";

/** Outcome of one forward step. Steps after a failure never run. */
export interface SagaStepOutcome {
  index: number;
  name: string;
  tool: string;
  result: ExecutionResult;
}

/** Outcome of one compensation attempt (or non-attempt). */
export interface SagaCompensationOutcome {
  /** Index of the forward step this compensation undoes. */
  stepIndex: number;
  stepName: string;
  /**
   * `compensated`: the compensating call succeeded.
   * `failed`: it ran (or its args could not be derived) and did not
   * succeed. `uncompensated`: the step declared no compensation.
   * `skipped`: not attempted because `compensation: "stop"` halted
   * rollback at an earlier failure.
   */
  outcome: "compensated" | "failed" | "uncompensated" | "skipped";
  /** Compensating tool, when one was declared. */
  tool?: string;
  /** The compensating call's result, when it ran. */
  result?: ExecutionResult;
  /** Why it failed without running (e.g. `argsFrom` threw). */
  errorMessage?: string;
}

export interface SagaResult {
  status: SagaStatus;
  /** Forward steps that ran, in order, including the failing one. */
  steps: SagaStepOutcome[];
  /** Index of the step that failed; absent when the saga completed. */
  failedStepIndex?: number;
  /**
   * Compensation outcomes in the order attempted (reverse step
   * order). Empty when the saga completed or the first step failed.
   */
  compensations: SagaCompensationOutcome[];
  startedAt: string;
  finishedAt: string;
}

function validateSaga(steps: SagaStep[], options: SagaOptions): void {
  if (!Array.isArray(steps) || steps.length === 0) {
    throw new ToolError("INVALID_SAGA", "saga steps must be a non-empty array");
  }
  if (
    options.compensation !== undefined &&
    options.compensation !== "continue" &&
    options.compensation !== "stop"
  ) {
    throw new ToolError("INVALID_SAGA", 'compensation must be "continue" or "stop"');
  }
  steps.forEach((step, index) => {
    const bad = (why: string): never => {
      throw new ToolError("INVALID_SAGA", `saga step ${index}: ${why}`);
    };
    if (step === null || typeof step !== "object") bad("step must be an object");
    if (typeof step.tool !== "string" || step.tool.length === 0) {
      bad("tool must be a non-empty string");
    }
    if (step.name !== undefined && (typeof step.name !== "string" || step.name.length === 0)) {
      bad("name must be a non-empty string when set");
    }
    for (const field of ["timeoutMs", "maxOutputBytes"] as const) {
      const value = step[field];
      if (value !== undefined && (!Number.isFinite(value) || value < 0)) {
        bad(`${field} must be a finite non-negative number`);
      }
    }
    const compensation = step.compensate;
    if (compensation !== undefined) {
      if (compensation === null || typeof compensation !== "object") {
        bad("compensate must be an object");
      }
      if (typeof compensation.tool !== "string" || compensation.tool.length === 0) {
        bad("compensate.tool must be a non-empty string");
      }
      if (compensation.args !== undefined && compensation.argsFrom !== undefined) {
        bad("compensate takes either args or argsFrom, not both");
      }
      if (compensation.argsFrom !== undefined && typeof compensation.argsFrom !== "function") {
        bad("compensate.argsFrom must be a function");
      }
    }
  });
}

/**
 * Run a saga against a sandbox. Shape errors throw `INVALID_SAGA`
 * before any handler runs; step failures never throw — they are
 * reported in the result after rollback is attempted.
 */
export async function executeSaga(
  sandbox: ToolCallSandbox,
  steps: SagaStep[],
  options: SagaOptions = {},
): Promise<SagaResult> {
  validateSaga(steps, options);
  const startedAt = new Date().toISOString();
  const outcomes: SagaStepOutcome[] = [];
  let failedStepIndex: number | undefined;

  for (let index = 0; index < steps.length; index += 1) {
    const step = steps[index] as SagaStep;
    const result = await sandbox.execute(step.tool, step.args, {
      ...(step.timeoutMs !== undefined ? { timeoutMs: step.timeoutMs } : {}),
      ...(step.maxOutputBytes !== undefined ? { maxOutputBytes: step.maxOutputBytes } : {}),
      ...(options.sessionId !== undefined ? { sessionId: options.sessionId } : {}),
    });
    outcomes.push({ index, name: step.name ?? step.tool, tool: step.tool, result });
    if (!result.ok) {
      failedStepIndex = index;
      break;
    }
  }

  if (failedStepIndex === undefined) {
    return {
      status: "completed",
      steps: outcomes,
      compensations: [],
      startedAt,
      finishedAt: new Date().toISOString(),
    };
  }

  // Roll back completed steps in reverse order. The failing step is
  // excluded: it never completed, so there is nothing of its to undo.
  const compensations: SagaCompensationOutcome[] = [];
  let halted = false;
  for (let index = failedStepIndex - 1; index >= 0; index -= 1) {
    const step = steps[index] as SagaStep;
    const stepOutcome = outcomes[index] as SagaStepOutcome;
    const base = { stepIndex: index, stepName: stepOutcome.name };
    if (halted) {
      compensations.push({
        ...base,
        outcome: "skipped",
        ...(step.compensate !== undefined ? { tool: step.compensate.tool } : {}),
      });
      continue;
    }
    if (step.compensate === undefined) {
      compensations.push({ ...base, outcome: "uncompensated" });
      continue;
    }
    const compensation = step.compensate;
    let compensationArgs: unknown;
    try {
      compensationArgs =
        compensation.argsFrom !== undefined
          ? compensation.argsFrom(stepOutcome.result)
          : compensation.args;
    } catch (err) {
      compensations.push({
        ...base,
        outcome: "failed",
        tool: compensation.tool,
        errorMessage: `compensation args could not be derived: ${
          err instanceof Error ? err.message : String(err)
        }`,
      });
      if (options.compensation === "stop") halted = true;
      continue;
    }
    const result = await sandbox.execute(compensation.tool, compensationArgs, {
      ...(options.sessionId !== undefined ? { sessionId: options.sessionId } : {}),
    });
    compensations.push({
      ...base,
      outcome: result.ok ? "compensated" : "failed",
      tool: compensation.tool,
      result,
    });
    if (!result.ok && options.compensation === "stop") halted = true;
  }

  const fullyRolledBack = compensations.every((entry) => entry.outcome === "compensated");
  return {
    status: fullyRolledBack ? "rolled-back" : "rollback-incomplete",
    steps: outcomes,
    failedStepIndex,
    compensations,
    startedAt,
    finishedAt: new Date().toISOString(),
  };
}
