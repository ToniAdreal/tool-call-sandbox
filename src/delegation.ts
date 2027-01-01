import { ToolError } from "./sandbox.js";

/**
 * Subagent delegation policy: scoped authority for multi-agent
 * harnesses. A parent agent holds a root grant (issued by the
 * operator) naming the tools it may call, optional per-argument
 * constraints, a budget share, an expiry, and a maximum delegation
 * depth. It may delegate to a subagent only a *narrowed* subset of
 * that authority:
 *
 *   - tools: a non-empty subset of the parent's tools, never a
 *     superset (`DELEGATION_SCOPE_EXCEEDED`);
 *   - argument constraints: every constraint the parent carries
 *     for a delegated tool must be kept and may only tighten
 *     (a smaller `oneOf`, a lower `max`, a higher `min`, a longer
 *     `prefix`, an `equals` inside the parent's set/range);
 *     dropping or loosening one is refused at issuance;
 *   - budget: the child's `maxCalls` / `maxCostUnits` share may
 *     not exceed the parent's *remaining* budget at issuance, and
 *     every admitted delegated call charges every grant in the
 *     chain, so siblings together can never spend past an
 *     ancestor's cap;
 *   - expiry: the child's expiry may not pass the parent's
 *     (omitting it inherits the parent's);
 *   - depth: root is depth 0; a child at exactly `maxDepth` is
 *     allowed, one deeper is refused
 *     (`DELEGATION_DEPTH_EXCEEDED`).
 *
 * Revoking any grant cascades: every descendant's next call denies
 * with `DELEGATION_REVOKED`, naming the revoked ancestor. Grants
 * are in-process policy objects identified by sequential ids
 * (`dlg-1`, `dlg-2`, …) — not cryptographically signed
 * credentials, and possession of an id is not authenticated, the
 * same caller-declared-identity boundary as `principal`. The
 * sandbox checks a delegated call after argument validation and
 * before capability/quorum approval, rate limiting, session
 * budget, and cost, so an out-of-scope subagent call never reaches
 * an approver and spends no tokens or money; the budget share is
 * reserved synchronously at admission (after every gate) and
 * re-checked there, so revocation or expiry during an approval
 * wait still blocks the call.
 */

/** One argument constraint. Values are JSON scalars. */
export type DelegationArgConstraint =
  | { kind: "equals"; value: string | number | boolean }
  | { kind: "oneOf"; values: Array<string | number | boolean> }
  | { kind: "max"; value: number }
  | { kind: "min"; value: number }
  | { kind: "prefix"; value: string };

/** Per-tool, per-argument constraints: tool name -> arg name -> constraint. */
export type DelegationArgConstraints = Record<
  string,
  Record<string, DelegationArgConstraint>
>;

/** A delegation budget share. At least one dimension per grant. */
export interface DelegationBudget {
  /** Maximum admitted calls under this grant (chain-charged). */
  maxCalls?: number;
  /** Maximum cumulative tool `costUnits` under this grant. */
  maxCostUnits?: number;
}

/** Operator-issued root authority for a parent agent. */
export interface DelegationRootSpec {
  /** Parent agent identity (caller-declared, not authenticated). */
  principal: string;
  /** Tools the parent may call and may delegate subsets of. */
  tools: string[];
  argConstraints?: DelegationArgConstraints;
  budget: DelegationBudget;
  /** Absolute expiry, ms since epoch. Exactly one of expiresAt/ttlMs. */
  expiresAt?: number;
  /** Lifetime from issuance, ms. Exactly one of expiresAt/ttlMs. */
  ttlMs?: number;
  /** Deepest allowed delegation depth (root = 0). Default 3, max 16. */
  maxDepth?: number;
}

/** A narrowed child grant a parent issues to a subagent. */
export interface DelegationSpec {
  /** Subagent identity (caller-declared, not authenticated). */
  principal: string;
  /** Non-empty subset of the parent's tools. */
  tools: string[];
  argConstraints?: DelegationArgConstraints;
  /** Share within the parent's remaining budget. */
  budget: DelegationBudget;
  /** Absolute expiry, ms since epoch; may not pass the parent's. */
  expiresAt?: number;
  /** Lifetime from issuance, ms; may not pass the parent's expiry. */
  ttlMs?: number;
}

export type DelegationStatus = "active" | "revoked" | "expired";

/** Immutable snapshot of one grant; safe to hand to callers. */
export interface DelegationGrant {
  id: string;
  parentId?: string;
  principal: string;
  depth: number;
  maxDepth: number;
  tools: string[];
  argConstraints: DelegationArgConstraints;
  budget: DelegationBudget;
  usedCalls: number;
  usedCostUnits: number;
  /** Present when the budget caps calls: cap minus used minus reserved. */
  remainingCalls?: number;
  remainingCostUnits?: number;
  issuedAt: string;
  expiresAt: string;
  /** Effective status, including revocation inherited from an ancestor. */
  status: DelegationStatus;
  revokedAt?: string;
  revokeReason?: string;
  /** Ancestor whose revocation cascades to this grant, when inherited. */
  revokedByAncestorId?: string;
}

/** One link of a delegation chain, root first. */
export interface DelegationChainLink {
  grantId: string;
  principal: string;
  depth: number;
}

/**
 * Delegation accounting recorded on the result and audit entry.
 * Carries identities and counters only, never argument values.
 */
export interface DelegationAudit {
  grantId: string;
  /** Leaf principal, present when the grant exists. */
  principal?: string;
  depth?: number;
  /** Root-to-leaf chain; empty when the grant id is unknown. */
  chain: DelegationChainLink[];
  /** True when this call was admitted and charged to the share. */
  charged: boolean;
  usedCalls?: number;
  remainingCalls?: number;
  usedCostUnits?: number;
  remainingCostUnits?: number;
  expiresAt?: string;
  /** Named denial code, present on delegation-gate denials. */
  denialCode?: string;
}

/** A budget reservation held between admission and settlement. */
export interface DelegationReservation {
  grantId: string;
  costUnits: number;
  settled: boolean;
}

/** Verdict of a delegation check; denials are named, never silent. */
export type DelegationVerdict =
  | { allowed: true; audit: DelegationAudit }
  | { allowed: false; errorCode: string; message: string; audit: DelegationAudit };

interface GrantState {
  id: string;
  parentId?: string;
  principal: string;
  depth: number;
  maxDepth: number;
  tools: string[];
  argConstraints: DelegationArgConstraints;
  budget: DelegationBudget;
  usedCalls: number;
  usedCostUnits: number;
  reservedCalls: number;
  reservedCostUnits: number;
  issuedAtMs: number;
  expiresAtMs: number;
  revokedAtMs?: number;
  revokeReason?: string;
}

const COST_EPSILON = 1e-9;
export const DEFAULT_DELEGATION_MAX_DEPTH = 3;
export const MAX_DELEGATION_DEPTH = 16;

function invalid(message: string): ToolError {
  return new ToolError("INVALID_DELEGATION", message);
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function validatePrincipal(value: unknown, where: string): string {
  if (typeof value !== "string" || value.trim().length === 0) {
    throw invalid(`${where} principal must be a non-empty string`);
  }
  if (value.length > 256 || /[\u0000-\u001f\u007f]/.test(value)) {
    throw invalid(`${where} principal must be at most 256 characters without control characters`);
  }
  return value.trim();
}

function validateTools(value: unknown, where: string): string[] {
  if (!Array.isArray(value) || value.length === 0) {
    throw invalid(`${where} tools must be a non-empty array of tool names`);
  }
  const tools: string[] = [];
  for (const tool of value) {
    if (typeof tool !== "string" || tool.trim().length === 0) {
      throw invalid(`${where} tools must be non-empty strings`);
    }
    if (tools.includes(tool)) throw invalid(`${where} tools list "${tool}" more than once`);
    tools.push(tool);
  }
  return tools;
}

function validateBudget(value: unknown, where: string): DelegationBudget {
  if (!isRecord(value)) throw invalid(`${where} budget must be an object`);
  for (const key of Object.keys(value)) {
    if (key !== "maxCalls" && key !== "maxCostUnits") {
      throw invalid(`unknown ${where} budget field "${key}"`);
    }
  }
  const budget: DelegationBudget = {};
  if (value.maxCalls !== undefined) {
    if (!Number.isInteger(value.maxCalls) || (value.maxCalls as number) < 1) {
      throw invalid(`${where} budget.maxCalls must be an integer >= 1`);
    }
    budget.maxCalls = value.maxCalls as number;
  }
  if (value.maxCostUnits !== undefined) {
    if (
      typeof value.maxCostUnits !== "number" ||
      !Number.isFinite(value.maxCostUnits) ||
      value.maxCostUnits <= 0
    ) {
      throw invalid(`${where} budget.maxCostUnits must be a finite number > 0`);
    }
    budget.maxCostUnits = value.maxCostUnits;
  }
  if (budget.maxCalls === undefined && budget.maxCostUnits === undefined) {
    throw invalid(`${where} budget must cap at least one of maxCalls / maxCostUnits`);
  }
  return budget;
}

function validateScalar(value: unknown, where: string): string | number | boolean {
  if (typeof value === "string" || typeof value === "boolean") return value;
  if (typeof value === "number" && Number.isFinite(value)) return value;
  throw invalid(`${where} value must be a string, finite number, or boolean`);
}

function validateConstraint(value: unknown, where: string): DelegationArgConstraint {
  if (!isRecord(value)) throw invalid(`${where} constraint must be an object`);
  const kind = value.kind;
  if (kind === "equals") {
    for (const key of Object.keys(value)) {
      if (key !== "kind" && key !== "value") throw invalid(`unknown ${where} constraint field "${key}"`);
    }
    return { kind, value: validateScalar(value.value, where) };
  }
  if (kind === "oneOf") {
    for (const key of Object.keys(value)) {
      if (key !== "kind" && key !== "values") throw invalid(`unknown ${where} constraint field "${key}"`);
    }
    if (!Array.isArray(value.values) || value.values.length === 0) {
      throw invalid(`${where} oneOf values must be a non-empty array`);
    }
    const values = value.values.map((v) => validateScalar(v, where));
    if (new Set(values.map((v) => `${typeof v}:${String(v)}`)).size !== values.length) {
      throw invalid(`${where} oneOf values must be distinct`);
    }
    return { kind, values };
  }
  if (kind === "max" || kind === "min") {
    for (const key of Object.keys(value)) {
      if (key !== "kind" && key !== "value") throw invalid(`unknown ${where} constraint field "${key}"`);
    }
    if (typeof value.value !== "number" || !Number.isFinite(value.value)) {
      throw invalid(`${where} ${kind} value must be a finite number`);
    }
    return { kind, value: value.value };
  }
  if (kind === "prefix") {
    for (const key of Object.keys(value)) {
      if (key !== "kind" && key !== "value") throw invalid(`unknown ${where} constraint field "${key}"`);
    }
    if (typeof value.value !== "string" || value.value.length === 0) {
      throw invalid(`${where} prefix value must be a non-empty string`);
    }
    return { kind, value: value.value };
  }
  throw invalid(`${where} constraint kind must be equals, oneOf, max, min, or prefix`);
}

function validateConstraints(
  value: unknown,
  tools: string[],
  where: string,
): DelegationArgConstraints {
  if (value === undefined) return {};
  if (!isRecord(value)) throw invalid(`${where} argConstraints must be an object`);
  const out: DelegationArgConstraints = {};
  for (const [tool, perArg] of Object.entries(value)) {
    if (!tools.includes(tool)) {
      throw invalid(`${where} argConstraints name tool "${tool}" outside the granted tools`);
    }
    if (!isRecord(perArg) || Object.keys(perArg).length === 0) {
      throw invalid(`${where} argConstraints["${tool}"] must be a non-empty object`);
    }
    out[tool] = {};
    for (const [arg, constraint] of Object.entries(perArg)) {
      if (arg.trim().length === 0) throw invalid(`${where} argConstraints arg names must be non-empty`);
      out[tool][arg] = validateConstraint(constraint, `${where} argConstraints["${tool}"].${arg}`);
    }
  }
  return out;
}

function copyConstraints(c: DelegationArgConstraints): DelegationArgConstraints {
  const out: DelegationArgConstraints = {};
  for (const [tool, perArg] of Object.entries(c)) {
    out[tool] = {};
    for (const [arg, constraint] of Object.entries(perArg)) {
      out[tool][arg] =
        constraint.kind === "oneOf"
          ? { kind: "oneOf", values: [...constraint.values] }
          : { ...constraint };
    }
  }
  return out;
}

/** Does a scalar satisfy a constraint? Type mismatches never satisfy. */
function scalarSatisfies(value: unknown, constraint: DelegationArgConstraint): boolean {
  switch (constraint.kind) {
    case "equals":
      return value === constraint.value;
    case "oneOf":
      return constraint.values.some((v) => v === value);
    case "max":
      return typeof value === "number" && Number.isFinite(value) && value <= constraint.value;
    case "min":
      return typeof value === "number" && Number.isFinite(value) && value >= constraint.value;
    case "prefix":
      return typeof value === "string" && value.startsWith(constraint.value);
  }
}

/**
 * Is `child` provably no wider than `parent`? Only tightenings the
 * checker can prove count; anything else (a `max` under an
 * `equals`, a `prefix` under an `equals`, …) is refused rather
 * than waved through.
 */
function constraintNarrows(
  child: DelegationArgConstraint,
  parent: DelegationArgConstraint,
): boolean {
  switch (child.kind) {
    case "equals":
      return scalarSatisfies(child.value, parent);
    case "oneOf":
      return child.values.every((v) => scalarSatisfies(v, parent));
    case "max":
      return parent.kind === "max" && child.value <= parent.value;
    case "min":
      return parent.kind === "min" && child.value >= parent.value;
    case "prefix":
      return parent.kind === "prefix" && child.value.startsWith(parent.value);
  }
}

/**
 * Registry of delegation grants for one sandbox. The sandbox owns
 * one and injects its clock; standalone use is equally supported
 * for guarding delegation outside tool execution.
 */
export class DelegationRegistry {
  private readonly grants = new Map<string, GrantState>();
  private counter = 0;

  constructor(private readonly now: () => number = Date.now) {}

  /** Issue root authority to a parent agent. */
  createRoot(spec: DelegationRootSpec): DelegationGrant {
    if (!isRecord(spec)) throw invalid("delegation root spec must be an object");
    for (const key of Object.keys(spec)) {
      if (
        !["principal", "tools", "argConstraints", "budget", "expiresAt", "ttlMs", "maxDepth"].includes(key)
      ) {
        throw invalid(`unknown delegation root field "${key}"`);
      }
    }
    const principal = validatePrincipal(spec.principal, "delegation root");
    const tools = validateTools(spec.tools, "delegation root");
    const budget = validateBudget(spec.budget, "delegation root");
    const argConstraints = validateConstraints(spec.argConstraints, tools, "delegation root");
    const maxDepth = spec.maxDepth ?? DEFAULT_DELEGATION_MAX_DEPTH;
    if (!Number.isInteger(maxDepth) || maxDepth < 0 || maxDepth > MAX_DELEGATION_DEPTH) {
      throw invalid(`delegation root maxDepth must be an integer 0..${MAX_DELEGATION_DEPTH}`);
    }
    const expiresAtMs = this.resolveExpiry(spec, "delegation root", true) as number;
    const grant = this.issue({
      principal,
      depth: 0,
      maxDepth,
      tools,
      argConstraints,
      budget,
      expiresAtMs,
    });
    return this.snapshot(grant.id) as DelegationGrant;
  }

  /**
   * Issue a narrowed child grant. Every widening — a tool outside
   * the parent's set, a dropped or loosened argument constraint, a
   * budget share past the parent's remaining budget, a later
   * expiry, a deeper chain than `maxDepth` — throws a named
   * `ToolError` and issues nothing.
   */
  delegate(parentId: string, spec: DelegationSpec): DelegationGrant {
    const parent = this.grants.get(parentId);
    if (parent === undefined) {
      throw new ToolError("DELEGATION_NOT_FOUND", `delegation grant "${parentId}" does not exist`);
    }
    if (!isRecord(spec)) throw invalid("delegation spec must be an object");
    for (const key of Object.keys(spec)) {
      if (!["principal", "tools", "argConstraints", "budget", "expiresAt", "ttlMs"].includes(key)) {
        throw invalid(`unknown delegation field "${key}"`);
      }
    }
    const nowMs = this.now();
    const revokedAncestor = this.chainOf(parent).find((g) => g.revokedAtMs !== undefined);
    if (revokedAncestor !== undefined) {
      throw new ToolError(
        "DELEGATION_REVOKED",
        `delegation grant "${revokedAncestor.id}" was revoked; its descendants cannot delegate further`,
      );
    }
    if (nowMs >= parent.expiresAtMs) {
      throw new ToolError("DELEGATION_EXPIRED", `delegation grant "${parent.id}" expired at ${new Date(parent.expiresAtMs).toISOString()}`);
    }
    const depth = parent.depth + 1;
    if (depth > parent.maxDepth) {
      throw new ToolError(
        "DELEGATION_DEPTH_EXCEEDED",
        `delegation depth ${depth} exceeds maxDepth ${parent.maxDepth} of root grant "${this.chainOf(parent)[0]?.id}"`,
      );
    }
    const principal = validatePrincipal(spec.principal, "delegation");
    const tools = validateTools(spec.tools, "delegation");
    for (const tool of tools) {
      if (!parent.tools.includes(tool)) {
        throw new ToolError(
          "DELEGATION_SCOPE_EXCEEDED",
          `tool "${tool}" is outside parent grant "${parent.id}" tools (${parent.tools.join(", ")})`,
        );
      }
    }
    const budget = validateBudget(spec.budget, "delegation");
    // The child must declare every dimension the parent caps, and
    // its share may not exceed what the parent has left right now.
    if (parent.budget.maxCalls !== undefined) {
      const remaining = parent.budget.maxCalls - parent.usedCalls - parent.reservedCalls;
      if (budget.maxCalls === undefined || budget.maxCalls > remaining) {
        throw new ToolError(
          "DELEGATION_BUDGET_EXCEEDED",
          `child maxCalls ${budget.maxCalls ?? "(undeclared)"} exceeds parent grant "${parent.id}" remaining calls ${remaining}`,
        );
      }
    }
    if (parent.budget.maxCostUnits !== undefined) {
      const remaining =
        parent.budget.maxCostUnits - parent.usedCostUnits - parent.reservedCostUnits;
      if (budget.maxCostUnits === undefined || budget.maxCostUnits > remaining + COST_EPSILON) {
        throw new ToolError(
          "DELEGATION_BUDGET_EXCEEDED",
          `child maxCostUnits ${budget.maxCostUnits ?? "(undeclared)"} exceeds parent grant "${parent.id}" remaining cost units ${remaining}`,
        );
      }
    }
    const argConstraints = validateConstraints(spec.argConstraints, tools, "delegation");
    for (const tool of tools) {
      const parentPerArg = parent.argConstraints[tool] ?? {};
      for (const [arg, parentConstraint] of Object.entries(parentPerArg)) {
        const childConstraint = argConstraints[tool]?.[arg];
        if (childConstraint === undefined || !constraintNarrows(childConstraint, parentConstraint)) {
          throw new ToolError(
            "DELEGATION_SCOPE_EXCEEDED",
            `argument constraint "${tool}".${arg} must be kept and may only narrow the parent grant "${parent.id}" constraint`,
          );
        }
      }
    }
    const declaredExpiry = this.resolveExpiry(spec, "delegation", false);
    const expiresAtMs = declaredExpiry ?? parent.expiresAtMs;
    if (expiresAtMs > parent.expiresAtMs) {
      throw new ToolError(
        "DELEGATION_SCOPE_EXCEEDED",
        `child expiry ${new Date(expiresAtMs).toISOString()} passes parent grant "${parent.id}" expiry ${new Date(parent.expiresAtMs).toISOString()}`,
      );
    }
    const grant = this.issue({
      parentId: parent.id,
      principal,
      depth,
      maxDepth: parent.maxDepth,
      tools,
      argConstraints,
      budget,
      expiresAtMs,
    });
    return this.snapshot(grant.id) as DelegationGrant;
  }

  /**
   * Revoke a grant; the revocation cascades to every descendant's
   * next call and to further delegation. Idempotent: revoking an
   * already-revoked grant keeps the first revocation record.
   */
  revoke(id: string, reason?: string): DelegationGrant {
    const grant = this.grants.get(id);
    if (grant === undefined) {
      throw new ToolError("DELEGATION_NOT_FOUND", `delegation grant "${id}" does not exist`);
    }
    if (reason !== undefined && typeof reason !== "string") {
      throw invalid("revoke reason must be a string");
    }
    if (grant.revokedAtMs === undefined) {
      grant.revokedAtMs = this.now();
      if (reason !== undefined && reason.trim().length > 0) grant.revokeReason = reason.trim();
    }
    return this.snapshot(id) as DelegationGrant;
  }

  /** Snapshot one grant, or `undefined` for an unknown id. */
  snapshot(id: string): DelegationGrant | undefined {
    const grant = this.grants.get(id);
    if (grant === undefined) return undefined;
    const chain = this.chainOf(grant);
    const revokedAncestor = chain.find((g) => g.revokedAtMs !== undefined);
    const status: DelegationStatus =
      revokedAncestor !== undefined
        ? "revoked"
        : this.now() >= grant.expiresAtMs
          ? "expired"
          : "active";
    return {
      id: grant.id,
      ...(grant.parentId !== undefined ? { parentId: grant.parentId } : {}),
      principal: grant.principal,
      depth: grant.depth,
      maxDepth: grant.maxDepth,
      tools: [...grant.tools],
      argConstraints: copyConstraints(grant.argConstraints),
      budget: { ...grant.budget },
      usedCalls: grant.usedCalls,
      usedCostUnits: grant.usedCostUnits,
      ...(grant.budget.maxCalls !== undefined
        ? { remainingCalls: grant.budget.maxCalls - grant.usedCalls - grant.reservedCalls }
        : {}),
      ...(grant.budget.maxCostUnits !== undefined
        ? {
            remainingCostUnits:
              grant.budget.maxCostUnits - grant.usedCostUnits - grant.reservedCostUnits,
          }
        : {}),
      issuedAt: new Date(grant.issuedAtMs).toISOString(),
      expiresAt: new Date(grant.expiresAtMs).toISOString(),
      status,
      ...(grant.revokedAtMs !== undefined
        ? { revokedAt: new Date(grant.revokedAtMs).toISOString() }
        : {}),
      ...(grant.revokeReason !== undefined ? { revokeReason: grant.revokeReason } : {}),
      ...(revokedAncestor !== undefined && revokedAncestor.id !== grant.id
        ? { revokedByAncestorId: revokedAncestor.id }
        : {}),
    };
  }

  /** Snapshots of every grant, in issuance order. */
  list(): DelegationGrant[] {
    return [...this.grants.keys()].map((id) => this.snapshot(id) as DelegationGrant);
  }

  /** Audit accounting for a grant id, charged or not; never throws. */
  auditFor(id: string, charged: boolean, denialCode?: string): DelegationAudit {
    const grant = this.grants.get(id);
    if (grant === undefined) {
      return {
        grantId: id,
        chain: [],
        charged: false,
        ...(denialCode !== undefined ? { denialCode } : {}),
      };
    }
    const snap = this.snapshot(id) as DelegationGrant;
    return {
      grantId: grant.id,
      principal: grant.principal,
      depth: grant.depth,
      chain: this.chainOf(grant).map((g) => ({
        grantId: g.id,
        principal: g.principal,
        depth: g.depth,
      })),
      charged,
      usedCalls: snap.usedCalls,
      ...(snap.remainingCalls !== undefined ? { remainingCalls: snap.remainingCalls } : {}),
      usedCostUnits: snap.usedCostUnits,
      ...(snap.remainingCostUnits !== undefined
        ? { remainingCostUnits: snap.remainingCostUnits }
        : {}),
      expiresAt: snap.expiresAt,
      ...(denialCode !== undefined ? { denialCode } : {}),
    };
  }

  /**
   * Check one delegated call without charging anything: grant
   * exists, no ancestor revoked, not expired (a call exactly at
   * the expiry instant is expired), principal matches when one is
   * declared, tool inside the granted subset, argument
   * constraints satisfied (a missing or mistyped argument fails
   * closed), and the whole chain's budget can cover the charge
   * (landing exactly on a cap is allowed).
   */
  check(
    id: string,
    call: { tool: string; args: unknown; costUnits: number; principal?: string },
  ): DelegationVerdict {
    const deny = (errorCode: string, message: string): DelegationVerdict => ({
      allowed: false,
      errorCode,
      message,
      audit: this.auditFor(id, false, errorCode),
    });
    const grant = this.grants.get(id);
    if (grant === undefined) {
      return deny("DELEGATION_NOT_FOUND", `delegation grant "${id}" does not exist; not executed`);
    }
    const chain = this.chainOf(grant);
    const revoked = chain.find((g) => g.revokedAtMs !== undefined);
    if (revoked !== undefined) {
      return deny(
        "DELEGATION_REVOKED",
        revoked.id === grant.id
          ? `delegation grant "${grant.id}" was revoked; not executed`
          : `delegation grant "${grant.id}" is revoked through ancestor "${revoked.id}"; not executed`,
      );
    }
    if (this.now() >= grant.expiresAtMs) {
      return deny(
        "DELEGATION_EXPIRED",
        `delegation grant "${grant.id}" expired at ${new Date(grant.expiresAtMs).toISOString()}; not executed`,
      );
    }
    if (call.principal !== undefined && call.principal !== grant.principal) {
      return deny(
        "DELEGATION_PRINCIPAL_MISMATCH",
        `delegation grant "${grant.id}" belongs to principal "${grant.principal}", not "${call.principal}"; not executed`,
      );
    }
    if (!grant.tools.includes(call.tool)) {
      return deny(
        "DELEGATION_SCOPE_EXCEEDED",
        `tool "${call.tool}" is outside delegation grant "${grant.id}" tools (${grant.tools.join(", ")}); not executed`,
      );
    }
    const perArg = grant.argConstraints[call.tool] ?? {};
    const args = isRecord(call.args) ? call.args : {};
    for (const [arg, constraint] of Object.entries(perArg)) {
      if (!scalarSatisfies(args[arg], constraint)) {
        return deny(
          "DELEGATION_ARG_CONSTRAINT",
          `argument "${arg}" of tool "${call.tool}" violates the delegation grant "${grant.id}" ${constraint.kind} constraint; not executed`,
        );
      }
    }
    for (const link of chain) {
      if (
        link.budget.maxCalls !== undefined &&
        link.usedCalls + link.reservedCalls + 1 > link.budget.maxCalls
      ) {
        return deny(
          "DELEGATION_BUDGET_EXHAUSTED",
          `delegation grant "${link.id}" call budget exhausted (${link.usedCalls + link.reservedCalls}/${link.budget.maxCalls} calls used); not executed`,
        );
      }
      if (
        link.budget.maxCostUnits !== undefined &&
        link.usedCostUnits + link.reservedCostUnits + call.costUnits >
          link.budget.maxCostUnits + COST_EPSILON
      ) {
        return deny(
          "DELEGATION_BUDGET_EXHAUSTED",
          `delegation grant "${link.id}" cost budget exhausted (${link.usedCostUnits + link.reservedCostUnits} + ${call.costUnits} would exceed ${link.budget.maxCostUnits} cost units); not executed`,
        );
      }
    }
    return { allowed: true, audit: this.auditFor(id, false) };
  }

  /**
   * Reserve the call's budget share on every grant in the chain.
   * Callers re-run `check` immediately before reserving, in the
   * same synchronous step, so concurrent calls cannot both spend
   * the last unit of a share.
   */
  reserve(id: string, costUnits: number): DelegationReservation {
    const grant = this.grants.get(id) as GrantState;
    for (const link of this.chainOf(grant)) {
      link.reservedCalls += 1;
      link.reservedCostUnits += costUnits;
    }
    return { grantId: id, costUnits, settled: false };
  }

  /** Settle a reservation into used counters. Idempotent. */
  settle(reservation: DelegationReservation | undefined): void {
    if (reservation === undefined || reservation.settled) return;
    reservation.settled = true;
    const grant = this.grants.get(reservation.grantId);
    if (grant === undefined) return;
    for (const link of this.chainOf(grant)) {
      link.reservedCalls -= 1;
      link.reservedCostUnits -= reservation.costUnits;
      link.usedCalls += 1;
      link.usedCostUnits += reservation.costUnits;
    }
  }

  private issue(fields: Omit<GrantState, "id" | "usedCalls" | "usedCostUnits" | "reservedCalls" | "reservedCostUnits" | "issuedAtMs">): GrantState {
    this.counter += 1;
    const grant: GrantState = {
      ...fields,
      id: `dlg-${this.counter}`,
      usedCalls: 0,
      usedCostUnits: 0,
      reservedCalls: 0,
      reservedCostUnits: 0,
      issuedAtMs: this.now(),
    };
    this.grants.set(grant.id, grant);
    return grant;
  }

  private chainOf(grant: GrantState): GrantState[] {
    const chain: GrantState[] = [];
    let current: GrantState | undefined = grant;
    while (current !== undefined) {
      chain.unshift(current);
      current = current.parentId !== undefined ? this.grants.get(current.parentId) : undefined;
    }
    return chain;
  }

  private resolveExpiry(
    spec: { expiresAt?: number; ttlMs?: number },
    where: string,
    required: boolean,
  ): number | undefined {
    if (spec.expiresAt !== undefined && spec.ttlMs !== undefined) {
      throw invalid(`${where} must declare only one of expiresAt / ttlMs`);
    }
    if (spec.expiresAt === undefined && spec.ttlMs === undefined) {
      if (required) throw invalid(`${where} must declare expiresAt or ttlMs`);
      return undefined;
    }
    const nowMs = this.now();
    const expiresAtMs =
      spec.expiresAt !== undefined ? spec.expiresAt : nowMs + (spec.ttlMs as number);
    if (typeof expiresAtMs !== "number" || !Number.isFinite(expiresAtMs) || expiresAtMs <= nowMs) {
      throw invalid(`${where} expiry must be in the future`);
    }
    if (spec.ttlMs !== undefined && (typeof spec.ttlMs !== "number" || !(spec.ttlMs > 0))) {
      throw invalid(`${where} ttlMs must be a finite number > 0`);
    }
    return expiresAtMs;
  }
}
