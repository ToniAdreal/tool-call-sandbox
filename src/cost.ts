import { ToolError } from "./sandbox.js";

/**
 * Cost accounting: monetary spend ledgers for priced tools, where
 * session budgets bound aggregate *volume* in abstract cost units
 * and rate limits bound call *rate*. Agent platforms also have to
 * answer "which principal burned how much money, on which tool" —
 * and to stop a principal at a money ceiling, not just a call
 * ceiling.
 *
 * A tool may declare a unit `price`: a fixed per-call amount or a
 * per-delivered-byte amount, in integer micro-units (1 unit =
 * 1,000,000 micro-units; the currency is the operator's choice).
 * Prices are caller-declared estimates, not a provider invoice —
 * the sandbox meters what the operator declared, exactly like
 * `costUnits`, but in money-denominated integers that reconcile.
 *
 * Every admitted execution of a priced tool appends one ledger
 * entry (tool, principal, session, amount, and the audit sequence
 * of the call that incurred it). Gate denials charge nothing and
 * append nothing. A handler that ran and then errored or timed
 * out still charges — the upstream work happened — mirroring
 * session-budget charging; a per-byte price charges only the
 * bytes actually delivered, so an errored call charges zero.
 * Each retry attempt is its own admitted execution and its own
 * ledger entry.
 *
 * An optional per-principal cost budget caps spend per UTC day
 * and/or per session. The check runs after the session-budget
 * gate and before the concurrency slot, against the call's
 * worst-case charge (per-byte prices reserve the full effective
 * output cap, settled down to delivered bytes), so concurrent
 * calls cannot both spend the last micro-unit. Denials are
 * `COST_BUDGET_EXHAUSTED`, named separately from the volume
 * budget's `BUDGET_EXHAUSTED`, and spend no rate tokens and no
 * session budget.
 *
 * `spendReport()` aggregates the ledger by tool and by principal
 * over an optional time window; its totals are computed from the
 * same entries `costLedger()` exposes, so a report always
 * reconciles entry-by-entry. Ledger and reservations are
 * single-process in-memory state, like budgets and buckets.
 */

/** Declared unit price of a tool, in integer micro-units. Exactly one basis. */
export type ToolPrice =
  | { perCallMicroUnits: number }
  | { perByteMicroUnits: number };

/** Which quantity a price multiplies. */
export type PriceBasis = "per-call" | "per-byte";

/** Tool price with validation applied, as stored. */
export interface NormalizedToolPrice {
  basis: PriceBasis;
  /** Integer micro-units per call, or per delivered byte. */
  microUnits: number;
}

/** Per-principal money ceilings. At least one window must be set. */
export interface PrincipalCostBudget {
  /** Maximum micro-units per principal per UTC calendar day. */
  maxMicroUnitsPerDay?: number;
  /** Maximum micro-units per principal within one session. */
  maxMicroUnitsPerSession?: number;
}

/** Sandbox-wide cost-budget configuration. */
export interface CostBudgetPolicy {
  perPrincipal: PrincipalCostBudget;
}

/** Cost-budget policy with validation applied, as stored. */
export interface NormalizedCostBudgetPolicy {
  perPrincipal: PrincipalCostBudget;
}

/** Which cost-budget window governed a denial. */
export type CostBudgetWindow = "day" | "session";

/**
 * Cost accounting recorded on the result and audit entry when the
 * tool declares a price. `charged` is true only when the handler
 * was admitted past every gate; denials carry `amountMicroUnits:
 * 0` and, for a cost-budget denial, the governing window. Spend
 * figures are the principal's settled totals after this call (or
 * at the denial), present when a cost budget is configured.
 */
export interface CostAudit {
  /** Caller identity the charge was attributed to, when known. */
  principal?: string;
  charged: boolean;
  /** Actual charge in micro-units; 0 when not charged. */
  amountMicroUnits: number;
  priceBasis: PriceBasis;
  /** Declared unit price in micro-units. */
  unitMicroUnits: number;
  /** Delivered bytes the charge was computed from; per-byte basis only. */
  deliveredBytes?: number;
  /** Governing window, present on a COST_BUDGET_EXHAUSTED denial. */
  exhaustedWindow?: CostBudgetWindow;
  /** Principal's UTC-day spend after this call, when a day cap applies. */
  daySpentMicroUnits?: number;
  dayLimitMicroUnits?: number;
  /** Principal's in-session spend after this call, when a session cap applies. */
  sessionSpentMicroUnits?: number;
  sessionLimitMicroUnits?: number;
}

/** One settled charge. Every entry names the audit entry that incurred it. */
export interface CostLedgerEntry {
  /** Ledger sequence, starting at 1, independent of the audit sequence. */
  seq: number;
  timestamp: string;
  tool: string;
  /** Attributed principal; absent for anonymous priced calls. */
  principal?: string;
  sessionId?: string;
  /** Audit sequence of the execution that incurred this charge. */
  auditSeq: number;
  /** Verdict of that execution (`allow`, `error`, or `timeout`). */
  decision: string;
  priceBasis: PriceBasis;
  unitMicroUnits: number;
  /** Delivered bytes charged from; per-byte basis only. */
  deliveredBytes?: number;
  amountMicroUnits: number;
}

/** Aggregated spend for one tool. */
export interface ToolSpendReport {
  tool: string;
  /** Charged executions (ledger entries) for this tool. */
  calls: number;
  amountMicroUnits: number;
}

/** Aggregated spend for one principal; `null` is the anonymous bucket. */
export interface PrincipalSpendReport {
  principal: string | null;
  calls: number;
  amountMicroUnits: number;
}

/** Whole-ledger spend report over an optional window. */
export interface SpendReport {
  /** Window start (epoch ms, inclusive), when one was given. */
  fromMs?: number;
  /** Window end (epoch ms, exclusive), when one was given. */
  toMs?: number;
  /** Ledger entries inside the window. */
  entries: number;
  totalMicroUnits: number;
  /** Sorted by spend descending, then tool name. */
  byTool: ToolSpendReport[];
  /** Sorted by spend descending, then principal (anonymous last on ties). */
  byPrincipal: PrincipalSpendReport[];
}

const MAX_MICRO_UNITS = 1_000_000_000_000;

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

function microUnitsField(
  value: unknown,
  where: string,
  code: string,
): number {
  if (
    !Number.isInteger(value) ||
    (value as number) < 0 ||
    (value as number) > MAX_MICRO_UNITS
  ) {
    throw new ToolError(
      code,
      `${where} must be an integer between 0 and ${MAX_MICRO_UNITS} micro-units`,
    );
  }
  return value as number;
}

/**
 * Validate a tool's `price` declaration. Fail-closed: exactly one
 * basis, integer micro-units, no unknown fields — a malformed
 * price throws `INVALID_TOOL` at registration rather than being
 * clamped into a charge the operator did not declare.
 */
export function normalizeToolPrice(
  price: ToolPrice | undefined,
  toolName: string,
): NormalizedToolPrice | undefined {
  if (price === undefined) return undefined;
  const where = `tool "${toolName}" price`;
  const raw = asRecord(price, where, "INVALID_TOOL");
  checkFields(raw, ["perCallMicroUnits", "perByteMicroUnits"], where, "INVALID_TOOL");
  const perCall = raw["perCallMicroUnits"];
  const perByte = raw["perByteMicroUnits"];
  if ((perCall === undefined) === (perByte === undefined)) {
    throw new ToolError(
      "INVALID_TOOL",
      `${where} must declare exactly one of perCallMicroUnits or perByteMicroUnits`,
    );
  }
  if (perCall !== undefined) {
    return {
      basis: "per-call",
      microUnits: microUnitsField(perCall, `${where}.perCallMicroUnits`, "INVALID_TOOL"),
    };
  }
  return {
    basis: "per-byte",
    microUnits: microUnitsField(perByte, `${where}.perByteMicroUnits`, "INVALID_TOOL"),
  };
}

/** Validate the sandbox-wide `costBudget` option. Throws `INVALID_OPTION`. */
export function normalizeCostBudget(
  policy: CostBudgetPolicy | undefined,
): NormalizedCostBudgetPolicy | undefined {
  if (policy === undefined) return undefined;
  const raw = asRecord(policy, "costBudget", "INVALID_OPTION");
  checkFields(raw, ["perPrincipal"], "costBudget", "INVALID_OPTION");
  if (raw["perPrincipal"] === undefined) {
    throw new ToolError("INVALID_OPTION", "costBudget must declare perPrincipal");
  }
  const perPrincipal = asRecord(
    raw["perPrincipal"],
    "costBudget.perPrincipal",
    "INVALID_OPTION",
  );
  checkFields(
    perPrincipal,
    ["maxMicroUnitsPerDay", "maxMicroUnitsPerSession"],
    "costBudget.perPrincipal",
    "INVALID_OPTION",
  );
  const day = perPrincipal["maxMicroUnitsPerDay"];
  const session = perPrincipal["maxMicroUnitsPerSession"];
  if (day === undefined && session === undefined) {
    throw new ToolError(
      "INVALID_OPTION",
      "costBudget.perPrincipal must declare maxMicroUnitsPerDay and/or maxMicroUnitsPerSession",
    );
  }
  return {
    perPrincipal: {
      ...(day !== undefined
        ? {
            maxMicroUnitsPerDay: microUnitsField(
              day,
              "costBudget.perPrincipal.maxMicroUnitsPerDay",
              "INVALID_OPTION",
            ),
          }
        : {}),
      ...(session !== undefined
        ? {
            maxMicroUnitsPerSession: microUnitsField(
              session,
              "costBudget.perPrincipal.maxMicroUnitsPerSession",
              "INVALID_OPTION",
            ),
          }
        : {}),
    },
  };
}

/** Worst-case charge of one call: the full amount, or cap bytes at unit price. */
export function worstCaseChargeMicroUnits(
  price: NormalizedToolPrice,
  outputCapBytes: number,
): number {
  return price.basis === "per-call"
    ? price.microUnits
    : price.microUnits * Math.max(0, outputCapBytes);
}

/** Actual charge once delivered bytes are known. */
export function settledChargeMicroUnits(
  price: NormalizedToolPrice,
  deliveredBytes: number,
): number {
  return price.basis === "per-call"
    ? price.microUnits
    : price.microUnits * Math.max(0, deliveredBytes);
}

/** UTC calendar-day key (`YYYY-MM-DD`) for an epoch-ms instant. */
export function utcDayKey(nowMs: number): string {
  return new Date(nowMs).toISOString().slice(0, 10);
}

/**
 * A worst-case amount held against a principal's windows while a
 * call is in flight. Released exactly once, when the call settles
 * (the ledger entry then carries the actual charge) or when the
 * admission is abandoned.
 */
export interface CostReservation {
  amountMicroUnits: number;
  dayKey?: string;
  sessionKey?: string;
  released: boolean;
}

/**
 * The spend ledger plus in-flight reservations. Budget checks
 * read settled-plus-reserved totals computed from the same
 * entries the report aggregates, so enforcement and reporting
 * can never disagree about what was spent.
 */
export class CostAccountant {
  private readonly ledger: CostLedgerEntry[] = [];
  private readonly reservedByKey = new Map<string, number>();
  private seq = 0;

  /** Settled entries, oldest first. Defensive copies. */
  entries(): CostLedgerEntry[] {
    return this.ledger.map((entry) => ({ ...entry }));
  }

  /** Append one settled charge; returns the stored entry. */
  append(entry: Omit<CostLedgerEntry, "seq">): CostLedgerEntry {
    this.seq += 1;
    const full: CostLedgerEntry = { seq: this.seq, ...entry };
    this.ledger.push(full);
    return { ...full };
  }

  private reserved(key: string): number {
    return this.reservedByKey.get(key) ?? 0;
  }

  /** Hold `amountMicroUnits` against the given windows until released. */
  reserve(
    amountMicroUnits: number,
    windows: { dayKey?: string; sessionKey?: string },
  ): CostReservation {
    const reservation: CostReservation = {
      amountMicroUnits,
      ...(windows.dayKey !== undefined ? { dayKey: windows.dayKey } : {}),
      ...(windows.sessionKey !== undefined ? { sessionKey: windows.sessionKey } : {}),
      released: false,
    };
    if (amountMicroUnits > 0) {
      for (const key of [windows.dayKey, windows.sessionKey]) {
        if (key !== undefined) {
          this.reservedByKey.set(key, this.reserved(key) + amountMicroUnits);
        }
      }
    }
    return reservation;
  }

  /** Release a reservation. Idempotent; safe in a `finally` safety net. */
  release(reservation: CostReservation | undefined): void {
    if (reservation === undefined || reservation.released) return;
    reservation.released = true;
    if (reservation.amountMicroUnits <= 0) return;
    for (const key of [reservation.dayKey, reservation.sessionKey]) {
      if (key !== undefined) {
        const next = this.reserved(key) - reservation.amountMicroUnits;
        if (next <= 0) this.reservedByKey.delete(key);
        else this.reservedByKey.set(key, next);
      }
    }
  }

  /** Reservation key for a principal's UTC-day window. */
  static dayWindowKey(principal: string, nowMs: number): string {
    return `day:${principal}:${utcDayKey(nowMs)}`;
  }

  /** Reservation key for a principal's in-session window. */
  static sessionWindowKey(principal: string, sessionId: string): string {
    return `session:${principal}:${sessionId}`;
  }

  /** Settled spend by a principal on the UTC day containing `nowMs`. */
  settledDaySpend(principal: string, nowMs: number): number {
    const day = utcDayKey(nowMs);
    let total = 0;
    for (const entry of this.ledger) {
      if (entry.principal === principal && entry.timestamp.slice(0, 10) === day) {
        total += entry.amountMicroUnits;
      }
    }
    return total;
  }

  /** Settled plus in-flight reserved spend for the principal's day window. */
  daySpend(principal: string, nowMs: number): number {
    return (
      this.settledDaySpend(principal, nowMs) +
      this.reserved(CostAccountant.dayWindowKey(principal, nowMs))
    );
  }

  /** Settled spend by a principal inside one session. */
  settledSessionSpend(principal: string, sessionId: string): number {
    let total = 0;
    for (const entry of this.ledger) {
      if (entry.principal === principal && entry.sessionId === sessionId) {
        total += entry.amountMicroUnits;
      }
    }
    return total;
  }

  /** Settled plus in-flight reserved spend for the session window. */
  sessionSpend(principal: string, sessionId: string): number {
    return (
      this.settledSessionSpend(principal, sessionId) +
      this.reserved(CostAccountant.sessionWindowKey(principal, sessionId))
    );
  }

  /**
   * Aggregate the ledger over `[fromMs, toMs)` (either bound
   * optional). Totals are summed from the entries themselves, so
   * `totalMicroUnits` always equals the by-tool and by-principal
   * sums and an independent recompute over `entries()`.
   */
  report(range: { fromMs?: number; toMs?: number } = {}): SpendReport {
    const { fromMs, toMs } = range;
    if (
      (fromMs !== undefined && !Number.isFinite(fromMs)) ||
      (toMs !== undefined && !Number.isFinite(toMs)) ||
      (fromMs !== undefined && toMs !== undefined && toMs < fromMs)
    ) {
      throw new ToolError(
        "INVALID_OPTION",
        "spendReport range must be finite epoch milliseconds with fromMs <= toMs",
      );
    }
    const byTool = new Map<string, ToolSpendReport>();
    const byPrincipal = new Map<string | null, PrincipalSpendReport>();
    let entries = 0;
    let totalMicroUnits = 0;
    for (const entry of this.ledger) {
      const atMs = Date.parse(entry.timestamp);
      if (fromMs !== undefined && atMs < fromMs) continue;
      if (toMs !== undefined && atMs >= toMs) continue;
      entries += 1;
      totalMicroUnits += entry.amountMicroUnits;
      const toolRow = byTool.get(entry.tool) ?? {
        tool: entry.tool,
        calls: 0,
        amountMicroUnits: 0,
      };
      toolRow.calls += 1;
      toolRow.amountMicroUnits += entry.amountMicroUnits;
      byTool.set(entry.tool, toolRow);
      const principalKey = entry.principal ?? null;
      const principalRow = byPrincipal.get(principalKey) ?? {
        principal: principalKey,
        calls: 0,
        amountMicroUnits: 0,
      };
      principalRow.calls += 1;
      principalRow.amountMicroUnits += entry.amountMicroUnits;
      byPrincipal.set(principalKey, principalRow);
    }
    const bySpendThenName = (
      a: { amountMicroUnits: number },
      b: { amountMicroUnits: number },
    ): number => b.amountMicroUnits - a.amountMicroUnits;
    return {
      ...(fromMs !== undefined ? { fromMs } : {}),
      ...(toMs !== undefined ? { toMs } : {}),
      entries,
      totalMicroUnits,
      byTool: [...byTool.values()].sort(
        (a, b) =>
          bySpendThenName(a, b) || (a.tool < b.tool ? -1 : a.tool > b.tool ? 1 : 0),
      ),
      byPrincipal: [...byPrincipal.values()].sort((a, b) => {
        const bySpend = bySpendThenName(a, b);
        if (bySpend !== 0) return bySpend;
        if (a.principal === null) return 1;
        if (b.principal === null) return -1;
        return a.principal < b.principal ? -1 : a.principal > b.principal ? 1 : 0;
      }),
    };
  }

  /** Forget every entry and reservation. Audit entries are not rewritten. */
  reset(): void {
    this.ledger.length = 0;
    this.reservedByKey.clear();
    this.seq = 0;
  }
}
