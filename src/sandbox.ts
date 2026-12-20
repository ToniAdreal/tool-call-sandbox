import { createHash } from "node:crypto";
import { validate, type Schema, type ValidationIssue } from "./validate.js";

/**
 * In-process tool-call sandbox for LLM agents.
 *
 * Every execution passes the same gates, in order:
 *   1. allowlist  — only registered tool names may run at all
 *   2. validation — arguments must satisfy the tool's schema
 *   3. concurrency — a hard cap on simultaneous executions
 *   4. timeout    — a per-call deadline, propagated via AbortSignal
 *   5. output cap — serialized output is truncated to a byte budget
 *
 * Every call, allowed or not, produces an audit entry. The audit log
 * stores a SHA-256 hash of the canonicalized arguments, never the
 * argument values themselves.
 *
 * This is a guardrail layer, not OS isolation: it does not protect
 * against malicious code running in the same process. See README.
 */

export type Decision = "allow" | "deny" | "timeout" | "error";

export interface ToolContext {
  signal: AbortSignal;
  tool: string;
}

export type ToolHandler = (args: Record<string, unknown>, ctx: ToolContext) => Promise<unknown> | unknown;

export interface ToolDefinition {
  name: string;
  description: string;
  inputSchema: Schema;
  /** Per-tool timeout override in milliseconds. */
  timeoutMs?: number;
  /** Per-tool output byte cap override. */
  maxOutputBytes?: number;
  handler: ToolHandler;
}

export interface SandboxOptions {
  defaultTimeoutMs?: number;
  defaultMaxOutputBytes?: number;
  maxConcurrent?: number;
  auditCapacity?: number;
  /** Injectable clock (milliseconds since epoch) for deterministic tests. */
  now?: () => number;
}

export interface ExecuteOptions {
  timeoutMs?: number;
  maxOutputBytes?: number;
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

export class ToolCallSandbox {
  private readonly tools = new Map<string, ToolDefinition>();
  private readonly audit: AuditEntry[] = [];
  private seq = 0;
  private active = 0;

  private readonly defaultTimeoutMs: number;
  private readonly defaultMaxOutputBytes: number;
  private readonly maxConcurrent: number;
  private readonly auditCapacity: number;
  private readonly now: () => number;

  constructor(options: SandboxOptions = {}) {
    this.defaultTimeoutMs = options.defaultTimeoutMs ?? 5_000;
    this.defaultMaxOutputBytes = options.defaultMaxOutputBytes ?? 8_192;
    this.maxConcurrent = options.maxConcurrent ?? 4;
    this.auditCapacity = options.auditCapacity ?? 1_000;
    this.now = options.now ?? Date.now;
    if (this.maxConcurrent < 1) throw new ToolError("INVALID_OPTION", "maxConcurrent must be >= 1");
    if (this.auditCapacity < 1) throw new ToolError("INVALID_OPTION", "auditCapacity must be >= 1");
  }

  register(tool: ToolDefinition): void {
    if (!tool.name) throw new ToolError("INVALID_TOOL", "tool name must be non-empty");
    if (this.tools.has(tool.name)) {
      throw new ToolError("DUPLICATE_TOOL", `tool "${tool.name}" is already registered`);
    }
    this.tools.set(tool.name, tool);
  }

  listTools(): Array<{ name: string; description: string; inputSchema: Schema }> {
    return [...this.tools.values()].map(({ name, description, inputSchema }) => ({
      name,
      description,
      inputSchema,
    }));
  }

  get activeCount(): number {
    return this.active;
  }

  auditLog(): AuditEntry[] {
    return this.audit.map((entry) => ({ ...entry }));
  }

  auditNdjson(): string {
    return this.audit.map((entry) => JSON.stringify(entry)).join("\n");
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

  private finish(
    startedAt: number,
    tool: string,
    args: unknown,
    partial: Omit<ExecutionResult, "tool" | "durationMs" | "auditSeq">,
  ): ExecutionResult {
    const durationMs = Math.max(0, this.now() - startedAt);
    const entry = this.record({
      tool,
      argsHash: hashArgs(args),
      decision: partial.decision,
      durationMs,
      truncated: partial.truncated,
      outputBytes: partial.outputBytes,
      ...(partial.errorCode !== undefined ? { errorCode: partial.errorCode } : {}),
    });
    return { ...partial, tool, durationMs, auditSeq: entry.seq };
  }

  async execute(name: string, args: unknown, options: ExecuteOptions = {}): Promise<ExecutionResult> {
    const startedAt = this.now();

    // Gate 1: allowlist. Unregistered names never reach a handler.
    const allowed = this.tools.has(name);
    if (!allowed) {
      return this.finish(startedAt, name, args, {
        ok: false,
        decision: "deny",
        truncated: false,
        outputBytes: 0,
        errorCode: "TOOL_NOT_ALLOWED",
        errorMessage: `tool "${name}" is not registered`,
      });
    }
    const tool = this.tools.get(name) as ToolDefinition;

    // Gate 2: argument validation against the tool's schema.
    const issues = validate(args, tool.inputSchema);
    if (issues.length > 0) {
      return this.finish(startedAt, name, args, {
        ok: false,
        decision: "deny",
        truncated: false,
        outputBytes: 0,
        errorCode: "INVALID_ARGUMENTS",
        errorMessage: `arguments failed validation (${issues.length} issue${issues.length === 1 ? "" : "s"})`,
        validationIssues: issues,
      });
    }

    // Gate 3: concurrency cap. Excess calls are denied, not queued,
    // so a burst cannot build up unbounded pending work.
    if (this.active >= this.maxConcurrent) {
      return this.finish(startedAt, name, args, {
        ok: false,
        decision: "deny",
        truncated: false,
        outputBytes: 0,
        errorCode: "CONCURRENCY_LIMIT",
        errorMessage: `concurrency limit of ${this.maxConcurrent} reached`,
      });
    }

    const timeoutMs = options.timeoutMs ?? tool.timeoutMs ?? this.defaultTimeoutMs;
    const maxOutputBytes = options.maxOutputBytes ?? tool.maxOutputBytes ?? this.defaultMaxOutputBytes;
    const controller = new AbortController();

    this.active += 1;
    try {
      const handlerPromise = Promise.resolve().then(() =>
        tool.handler(args as Record<string, unknown>, { signal: controller.signal, tool: name }),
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

      let raw: unknown;
      try {
        raw = await Promise.race([handlerPromise, timeoutPromise]);
      } catch (err) {
        if (err === TIMEOUT_MARKER) {
          return this.finish(startedAt, name, args, {
            ok: false,
            decision: "timeout",
            truncated: false,
            outputBytes: 0,
            errorCode: "TIMEOUT",
            errorMessage: `tool "${name}" exceeded its ${timeoutMs}ms timeout`,
          });
        }
        const code = err instanceof ToolError ? err.code : "TOOL_ERROR";
        const message = err instanceof Error ? err.message : String(err);
        return this.finish(startedAt, name, args, {
          ok: false,
          decision: "error",
          truncated: false,
          outputBytes: 0,
          errorCode: code,
          errorMessage: message,
        });
      } finally {
        if (timer !== undefined) clearTimeout(timer);
      }

      // Gate 5: serialize and bound the output.
      let text: string;
      if (typeof raw === "string") {
        text = raw;
      } else if (raw === undefined) {
        text = "";
      } else {
        try {
          text = JSON.stringify(raw) ?? "";
        } catch {
          return this.finish(startedAt, name, args, {
            ok: false,
            decision: "error",
            truncated: false,
            outputBytes: 0,
            errorCode: "OUTPUT_NOT_SERIALIZABLE",
            errorMessage: `tool "${name}" returned output that is not JSON-serializable`,
          });
        }
      }

      const bytes = Buffer.from(text, "utf8");
      const outputBytes = bytes.length;
      let truncated = false;
      let output = text;
      if (outputBytes > maxOutputBytes) {
        truncated = true;
        output = bytes.subarray(0, maxOutputBytes).toString("utf8");
      }

      return this.finish(startedAt, name, args, {
        ok: true,
        decision: "allow",
        output,
        truncated,
        outputBytes,
      });
    } finally {
      this.active -= 1;
    }
  }
}
