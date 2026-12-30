import { redactSecrets, emptyRedactionSummary } from "./redact.js";
import {
  ToolError,
  canonicalJson,
  hashArgs,
  type Decision,
  type ExecuteOptions,
  type ExecutionResult,
} from "./sandbox.js";

/**
 * Record-replay cassettes for deterministic agent evals.
 *
 * Agent regression evals should not re-hit real tools on every run:
 * upstream data drifts, paid tools charge again, and a flaky
 * dependency turns a behaviour regression into noise. A cassette
 * records each tool interaction once — tool name, redacted
 * arguments, their canonical fingerprint, and the result snapshot,
 * including gate denials with their named reason — and replays it
 * deterministically: a replayed call returns the recorded result
 * without touching a handler, a retry policy, or a cost ledger.
 *
 * Matching is by fingerprint: SHA-256 over the canonical JSON of
 * the *redacted* arguments (the same `hashArgs`/`canonicalJson`
 * the audit trail uses, applied after redaction). Redacting before
 * fingerprinting means a secret value never lands in the cassette
 * and does not affect matching — replaying with a rotated key
 * still hits, and the cassette is safe to commit as an eval
 * fixture. The trade-off is explicit: two calls that differ only
 * in a redacted secret value are the same call to a cassette.
 *
 * Replay never falls through to a real call. A call with no
 * matching recorded entry denies with `CASSETTE_MISS`, naming the
 * expected next entry in ordered mode so parameter drift is
 * visible in the eval output instead of silently executing.
 * `diffReport()` lists matched, missed, and unconsumed entries —
 * the extra/missing/drifted calls an eval assertion needs — and
 * `assertExhausted()` fails when recorded calls were never
 * replayed, catching an agent that stopped calling a tool.
 *
 * Honest boundaries: a cassette is an in-process value with a
 * JSON exchange format (`serializeCassette`/`parseCassette`), not
 * a storage engine. Redaction reuses the sandbox scrubber plus
 * secret-named argument fields; it is shape-and-entropy
 * heuristics, not complete DLP, so review a cassette before
 * committing it like any other fixture. Replay reproduces the
 * recorded result snapshot (output, decision, error code), not
 * timing, streaming chunk boundaries, or side effects.
 */

/** Anything with the sandbox execute shape: a sandbox, a recorder, a replayer. */
export interface ToolExecutor {
  execute(
    name: string,
    args: unknown,
    options?: ExecuteOptions,
  ): Promise<ExecutionResult>;
}

export type CassetteMatchMode = "ordered" | "unordered";

/** Result snapshot stored per recorded call. Text is redacted. */
export interface CassetteResultSnapshot {
  ok: boolean;
  decision: Decision;
  output?: string;
  truncated: boolean;
  outputBytes: number;
  errorCode?: string;
  errorMessage?: string;
}

export interface CassetteEntry {
  /** 1-based position in recording order. */
  seq: number;
  tool: string;
  /** SHA-256 of the canonical JSON of the redacted arguments. */
  argsHash: string;
  /** Redacted arguments as recorded; secrets are placeholders. */
  args: unknown;
  result: CassetteResultSnapshot;
}

export interface Cassette {
  version: 1;
  recordedAt: string;
  entries: CassetteEntry[];
}

export interface CassetteMiss {
  tool: string;
  argsHash: string;
  args: unknown;
  /**
   * In ordered mode, the entry that was expected next (its tool
   * and fingerprint), so drift reads as expected-vs-actual. In
   * unordered mode, the first unconsumed entry for the same tool,
   * when one exists, as the nearest drift candidate.
   */
  expected?: { seq: number; tool: string; argsHash: string; args: unknown };
  /** Same tool as expected but different arguments: parameter drift. */
  parameterDrift: boolean;
}

export interface CassetteDiffReport {
  recorded: number;
  matched: number;
  misses: CassetteMiss[];
  /** Recorded entries never replayed (missing calls in the eval run). */
  unconsumed: CassetteEntry[];
  /** True when every recorded entry matched and nothing missed. */
  clean: boolean;
}

const SECRET_FIELD =
  /^(api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|secret|password|passwd|authorization)$/i;

/**
 * Deep-redact a value for storage in a cassette: strings pass
 * through the sandbox scrubber, and a string under a secret-named
 * field is replaced whole even when its shape matches nothing
 * known. Returns a fresh structure; the input is not retained.
 */
export function redactForCassette(value: unknown): unknown {
  if (typeof value === "string") return redactSecrets(value).text;
  if (Array.isArray(value)) return value.map((item) => redactForCassette(item));
  if (value !== null && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [key, entry] of Object.entries(value as Record<string, unknown>)) {
      if (entry === undefined) continue;
      out[key] =
        SECRET_FIELD.test(key) && typeof entry === "string"
          ? "[REDACTED:api-key]"
          : redactForCassette(entry);
    }
    return out;
  }
  return value;
}

/** Fingerprint a call the way cassettes match it: hash of redacted canonical args. */
export function fingerprintCall(args: unknown): string {
  return hashArgs(redactForCassette(args));
}

function snapshotOf(result: ExecutionResult): CassetteResultSnapshot {
  const snapshot: CassetteResultSnapshot = {
    ok: result.ok,
    decision: result.decision,
    truncated: result.truncated,
    outputBytes: result.outputBytes,
  };
  if (result.output !== undefined) {
    snapshot.output = redactSecrets(result.output).text;
  }
  if (result.errorCode !== undefined) snapshot.errorCode = result.errorCode;
  if (result.errorMessage !== undefined) {
    snapshot.errorMessage = redactSecrets(result.errorMessage).text;
  }
  return snapshot;
}

function cloneEntry(entry: CassetteEntry): CassetteEntry {
  return JSON.parse(JSON.stringify(entry)) as CassetteEntry;
}

/**
 * Wraps an executor and records every call, including denials and
 * errors, into a cassette. The wrapped executor's result is
 * returned unchanged; recording adds no gate of its own.
 */
export class CassetteRecorder implements ToolExecutor {
  private readonly inner: ToolExecutor;
  private readonly now: () => number;
  private readonly recorded: CassetteEntry[] = [];

  constructor(inner: ToolExecutor, options: { now?: () => number } = {}) {
    this.inner = inner;
    this.now = options.now ?? Date.now;
  }

  async execute(
    name: string,
    args: unknown,
    options: ExecuteOptions = {},
  ): Promise<ExecutionResult> {
    const redactedArgs = redactForCassette(args);
    const argsHash = hashArgs(redactedArgs);
    let result: ExecutionResult;
    try {
      result = await this.inner.execute(name, args, options);
    } catch (error) {
      // An executor that throws instead of returning a result is
      // still recorded, as an error entry, then rethrown unchanged.
      const code = error instanceof ToolError ? error.code : "TOOL_ERROR";
      const message = error instanceof Error ? error.message : String(error);
      this.recorded.push({
        seq: this.recorded.length + 1,
        tool: name,
        argsHash,
        args: redactedArgs,
        result: {
          ok: false,
          decision: "error",
          truncated: false,
          outputBytes: 0,
          errorCode: code,
          errorMessage: redactSecrets(message).text,
        },
      });
      throw error;
    }
    this.recorded.push({
      seq: this.recorded.length + 1,
      tool: name,
      argsHash,
      args: redactedArgs,
      result: snapshotOf(result),
    });
    return result;
  }

  /** Entries recorded so far, as defensive copies. */
  entries(): CassetteEntry[] {
    return this.recorded.map(cloneEntry);
  }

  /** The cassette value, ready for `serializeCassette`. */
  cassette(): Cassette {
    return {
      version: 1,
      recordedAt: new Date(this.now()).toISOString(),
      entries: this.entries(),
    };
  }
}

export function serializeCassette(cassette: Cassette): string {
  return `${JSON.stringify(cassette, null, 2)}\n`;
}

const DECISIONS: ReadonlySet<string> = new Set(["allow", "deny", "timeout", "error"]);
const HASH_SHAPE = /^[0-9a-f]{64}$/;

function invalid(reason: string): ToolError {
  return new ToolError("CASSETTE_INVALID", `invalid cassette: ${reason}`);
}

/**
 * Parse and validate a cassette from JSON text or a plain value.
 * Malformed input fails closed with `CASSETTE_INVALID` — a
 * half-valid fixture must never replay as if it were whole.
 * Entry fingerprints are re-derived from the stored redacted
 * arguments, so a hand-edited entry whose hash no longer matches
 * its arguments is rejected rather than silently never matching.
 */
export function parseCassette(input: string | unknown): Cassette {
  let value: unknown = input;
  if (typeof input === "string") {
    try {
      value = JSON.parse(input) as unknown;
    } catch {
      throw invalid("not valid JSON");
    }
  }
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw invalid("top level must be an object");
  }
  const cassette = value as Record<string, unknown>;
  if (cassette["version"] !== 1) throw invalid("version must be 1");
  if (typeof cassette["recordedAt"] !== "string" || cassette["recordedAt"] === "") {
    throw invalid("recordedAt must be a non-empty string");
  }
  if (!Array.isArray(cassette["entries"])) throw invalid("entries must be an array");
  const entries: CassetteEntry[] = cassette["entries"].map((raw, index) => {
    const where = `entries[${index}]`;
    if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
      throw invalid(`${where} must be an object`);
    }
    const entry = raw as Record<string, unknown>;
    if (entry["seq"] !== index + 1) {
      throw invalid(`${where}.seq must be ${index + 1} (contiguous from 1)`);
    }
    if (typeof entry["tool"] !== "string" || entry["tool"] === "") {
      throw invalid(`${where}.tool must be a non-empty string`);
    }
    if (typeof entry["argsHash"] !== "string" || !HASH_SHAPE.test(entry["argsHash"])) {
      throw invalid(`${where}.argsHash must be a SHA-256 hex digest`);
    }
    if (!("args" in entry)) throw invalid(`${where}.args is required`);
    if (hashArgs(entry["args"]) !== entry["argsHash"]) {
      throw invalid(`${where}.argsHash does not match its recorded arguments`);
    }
    const result = entry["result"];
    if (result === null || typeof result !== "object" || Array.isArray(result)) {
      throw invalid(`${where}.result must be an object`);
    }
    const snapshot = result as Record<string, unknown>;
    if (typeof snapshot["ok"] !== "boolean") throw invalid(`${where}.result.ok must be a boolean`);
    if (typeof snapshot["decision"] !== "string" || !DECISIONS.has(snapshot["decision"])) {
      throw invalid(`${where}.result.decision must be allow, deny, timeout, or error`);
    }
    if (typeof snapshot["truncated"] !== "boolean") {
      throw invalid(`${where}.result.truncated must be a boolean`);
    }
    if (
      typeof snapshot["outputBytes"] !== "number" ||
      !Number.isInteger(snapshot["outputBytes"]) ||
      snapshot["outputBytes"] < 0
    ) {
      throw invalid(`${where}.result.outputBytes must be a non-negative integer`);
    }
    for (const field of ["output", "errorCode", "errorMessage"] as const) {
      if (snapshot[field] !== undefined && typeof snapshot[field] !== "string") {
        throw invalid(`${where}.result.${field} must be a string when present`);
      }
    }
    return cloneEntry(entry as unknown as CassetteEntry);
  });
  return { version: 1, recordedAt: cassette["recordedAt"], entries };
}

/**
 * Replays a cassette deterministically. Holds no executor: a hit
 * returns the recorded snapshot, a miss denies with
 * `CASSETTE_MISS`, and neither path runs a handler, spends a
 * retry, or charges cost.
 *
 * `ordered` (default) requires calls in recording order — the
 * next call must match the next unconsumed entry. `unordered`
 * matches any unconsumed entry with the same tool and
 * fingerprint, for agents whose independent calls may interleave.
 * Either way each entry replays at most once: a repeated identical
 * call needs a repeated recorded entry.
 */
export class CassetteReplayer implements ToolExecutor {
  private readonly cassette: Cassette;
  private readonly mode: CassetteMatchMode;
  private readonly consumed = new Set<number>();
  private readonly missLog: CassetteMiss[] = [];
  private matchedCount = 0;

  constructor(
    cassette: Cassette | string,
    options: { match?: CassetteMatchMode } = {},
  ) {
    this.cassette = parseCassette(
      typeof cassette === "string" ? cassette : (cassette as unknown),
    );
    this.mode = options.match ?? "ordered";
    if (this.mode !== "ordered" && this.mode !== "unordered") {
      throw new ToolError(
        "INVALID_OPTION",
        `cassette match mode must be "ordered" or "unordered", got ${JSON.stringify(this.mode)}`,
      );
    }
  }

  async execute(name: string, args: unknown): Promise<ExecutionResult> {
    const redactedArgs = redactForCassette(args);
    const argsHash = hashArgs(redactedArgs);
    const next = this.cassette.entries.find((entry) => !this.consumed.has(entry.seq));
    const hit =
      this.mode === "ordered"
        ? next !== undefined && next.tool === name && next.argsHash === argsHash
          ? next
          : undefined
        : this.cassette.entries.find(
            (entry) =>
              !this.consumed.has(entry.seq) &&
              entry.tool === name &&
              entry.argsHash === argsHash,
          );

    if (hit === undefined) {
      const expected =
        this.mode === "ordered"
          ? next
          : this.cassette.entries.find(
              (entry) => !this.consumed.has(entry.seq) && entry.tool === name,
            );
      const miss: CassetteMiss = {
        tool: name,
        argsHash,
        args: redactedArgs,
        parameterDrift: expected !== undefined && expected.tool === name,
      };
      if (expected !== undefined) {
        miss.expected = {
          seq: expected.seq,
          tool: expected.tool,
          argsHash: expected.argsHash,
          args: JSON.parse(JSON.stringify(expected.args)) as unknown,
        };
      }
      this.missLog.push(miss);
      const detail =
        expected === undefined
          ? "no recorded entries remain"
          : miss.parameterDrift
            ? `parameter drift against recorded entry #${expected.seq} ` +
              `(expected ${canonicalJson(expected.args)}, got ${canonicalJson(redactedArgs)})`
            : `expected recorded entry #${expected.seq} (${expected.tool}) next`;
      return {
        ok: false,
        tool: name,
        decision: "deny",
        truncated: false,
        outputBytes: 0,
        errorCode: "CASSETTE_MISS",
        errorMessage: `cassette miss for tool "${name}": ${detail}; real call not executed`,
        durationMs: 0,
        auditSeq: -1,
        redactions: emptyRedactionSummary("strict"),
      };
    }

    this.consumed.add(hit.seq);
    this.matchedCount += 1;
    const result: ExecutionResult = {
      ok: hit.result.ok,
      tool: hit.tool,
      decision: hit.result.decision,
      truncated: hit.result.truncated,
      outputBytes: hit.result.outputBytes,
      durationMs: 0,
      auditSeq: hit.seq,
      redactions: emptyRedactionSummary("strict"),
    };
    if (hit.result.output !== undefined) result.output = hit.result.output;
    if (hit.result.errorCode !== undefined) result.errorCode = hit.result.errorCode;
    if (hit.result.errorMessage !== undefined) {
      result.errorMessage = hit.result.errorMessage;
    }
    return result;
  }

  /** Matched, missed, and unconsumed entries, for eval assertions. */
  diffReport(): CassetteDiffReport {
    const unconsumed = this.cassette.entries
      .filter((entry) => !this.consumed.has(entry.seq))
      .map(cloneEntry);
    return {
      recorded: this.cassette.entries.length,
      matched: this.matchedCount,
      misses: JSON.parse(JSON.stringify(this.missLog)) as CassetteMiss[],
      unconsumed,
      clean: this.missLog.length === 0 && unconsumed.length === 0,
    };
  }

  /**
   * Fail the eval when recorded calls were never replayed or any
   * call missed. Throws `CASSETTE_INCOMPLETE` naming both counts.
   */
  assertExhausted(): void {
    const report = this.diffReport();
    if (report.clean) return;
    throw new ToolError(
      "CASSETTE_INCOMPLETE",
      `cassette replay incomplete: ${report.matched}/${report.recorded} matched, ` +
        `${report.misses.length} miss(es), ${report.unconsumed.length} unconsumed ` +
        `entr${report.unconsumed.length === 1 ? "y" : "ies"}` +
        (report.unconsumed.length > 0
          ? ` (next unconsumed: #${report.unconsumed[0]?.seq} ${report.unconsumed[0]?.tool})`
          : ""),
    );
  }
}
