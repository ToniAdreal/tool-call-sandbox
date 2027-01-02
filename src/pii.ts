/**
 * PII egress guard for tool-call arguments.
 *
 * Secret redaction (`redact.ts`) scrubs credentials out of what a
 * tool returns. This module guards the other direction: personal
 * data the model puts into tool *arguments* on its way to an
 * external system (a CRM update, a support ticket, a payment
 * call). The sandbox scans the validated arguments before
 * delegation, approval, and execution, and applies one of three
 * modes:
 *
 *   - `block` — any finding outside the allowlist denies the call
 *     with `PII_EGRESS_BLOCKED`; the handler never runs.
 *   - `mask`  — findings are replaced with `[PII:<category>]`
 *     placeholders in a cloned argument tree, and the handler
 *     receives the masked copy. The caller's object is untouched.
 *   - `audit` — arguments pass unchanged; findings are recorded
 *     for visibility while a policy is being tuned.
 *
 * A tool that legitimately receives a category (an email tool
 * receiving addresses, a payments tool receiving card numbers)
 * declares it in `allow`; allowed findings are counted separately
 * and never block or mask.
 *
 * Detection is shape-plus-checksum, not a DLP guarantee: emails,
 * formatted/E.164 phone numbers, payment cards that pass Luhn,
 * IBANs that pass mod-97, and SSNs with valid area/group/serial
 * ranges. Names, addresses, free-form identifiers, split or
 * encoded values, and numbers carried as JSON numbers (not
 * strings) are not detected. Findings record path, category, and
 * count only — never the matched value.
 */

import { ToolError } from "./sandbox.js";

export type PiiCategory = "email" | "phone" | "credit-card" | "iban" | "ssn";

export type PiiEgressMode = "block" | "mask" | "audit";

export interface PiiEgressPolicy {
  mode: PiiEgressMode;
  /** Categories this tool may legitimately receive. */
  allow?: PiiCategory[];
}

export interface NormalizedPiiEgressPolicy {
  mode: PiiEgressMode;
  allow: PiiCategory[];
}

export type PiiVerdict =
  | "clean"
  | "allowed"
  | "masked"
  | "audited"
  | "blocked"
  | "off";

/** One aggregated finding: where, what kind, how many. No values. */
export interface PiiFinding {
  /** JSON-path style location, e.g. `$.customer.email`, `$.items[2].note`. */
  path: string;
  category: PiiCategory;
  count: number;
  /** True when the category is on the policy allowlist. */
  allowed: boolean;
}

export interface PiiEgressSummary {
  mode: PiiEgressMode | "off";
  verdict: PiiVerdict;
  /** Actionable findings (not allowlisted). */
  total: number;
  /** Allowlisted findings, counted but never acted on. */
  allowedTotal: number;
  byCategory: Partial<Record<PiiCategory, number>>;
  allowedByCategory: Partial<Record<PiiCategory, number>>;
  /** Aggregated by path + category, capped; counts stay exact. */
  findings: PiiFinding[];
  /** True when findings were capped or the scan hit its limits. */
  truncated: boolean;
}

export interface PiiGuardResult {
  /** Arguments the handler may receive (masked clone in mask mode). */
  args: unknown;
  summary: PiiEgressSummary;
  /** True when the call must not proceed (block mode, or scan limits). */
  blocked: boolean;
}

const CATEGORIES: readonly PiiCategory[] = [
  "email",
  "phone",
  "credit-card",
  "iban",
  "ssn",
];

const MAX_FINDINGS = 50;
const MAX_DEPTH = 32;
const MAX_NODES = 10_000;

/**
 * Validate and normalize a declared policy. `undefined` stays
 * `undefined` (no guard). Malformed declarations throw
 * `INVALID_POLICY` naming the declaration site.
 */
export function normalizePiiEgress(
  policy: PiiEgressPolicy | undefined,
  where: string,
): NormalizedPiiEgressPolicy | undefined {
  if (policy === undefined) return undefined;
  if (policy === null || typeof policy !== "object" || Array.isArray(policy)) {
    throw new ToolError("INVALID_POLICY", `${where} piiEgress must be an object with a mode`);
  }
  if (policy.mode !== "block" && policy.mode !== "mask" && policy.mode !== "audit") {
    throw new ToolError("INVALID_POLICY", `${where} piiEgress mode must be "block", "mask", or "audit"`);
  }
  const allow: PiiCategory[] = [];
  if (policy.allow !== undefined) {
    if (!Array.isArray(policy.allow)) {
      throw new ToolError("INVALID_POLICY", `${where} piiEgress allow must be an array of categories`);
    }
    for (const category of policy.allow) {
      if (!CATEGORIES.includes(category)) {
        throw new ToolError("INVALID_POLICY", 
          `${where} piiEgress allow has unknown category ${JSON.stringify(category)}`,
        );
      }
      if (!allow.includes(category)) allow.push(category);
    }
  }
  return { mode: policy.mode, allow };
}

export function emptyPiiSummary(
  mode: PiiEgressMode | "off",
): PiiEgressSummary {
  return {
    mode,
    verdict: mode === "off" ? "off" : "clean",
    total: 0,
    allowedTotal: 0,
    byCategory: {},
    allowedByCategory: {},
    findings: [],
    truncated: false,
  };
}

/** Deep-copy a summary so audit/result copies cannot alias each other. */
export function copyPiiSummary(summary: PiiEgressSummary): PiiEgressSummary {
  return {
    ...summary,
    byCategory: { ...summary.byCategory },
    allowedByCategory: { ...summary.allowedByCategory },
    findings: summary.findings.map((finding) => ({ ...finding })),
  };
}

interface Span {
  category: PiiCategory;
  start: number;
  end: number;
}

function luhnValid(digits: string): boolean {
  let sum = 0;
  let double = false;
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    let d = digits.charCodeAt(i) - 48;
    if (double) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    double = !double;
  }
  return sum % 10 === 0;
}

function ibanValid(candidate: string): boolean {
  const compact = candidate.replace(/ /g, "");
  if (compact.length < 15 || compact.length > 34) return false;
  const rearranged = compact.slice(4) + compact.slice(0, 4);
  let remainder = 0;
  for (const ch of rearranged) {
    const code =
      ch >= "0" && ch <= "9"
        ? ch.charCodeAt(0) - 48
        : ch.charCodeAt(0) - 55; // A=10 .. Z=35
    remainder =
      code >= 10
        ? (remainder * 100 + code) % 97
        : (remainder * 10 + code) % 97;
  }
  return remainder === 1;
}

interface Detector {
  category: PiiCategory;
  pattern: RegExp;
  valid?: (match: string) => boolean;
}

// Order matters: structured/checksummed shapes first so a card or
// IBAN is never also counted as a phone number. Overlapping spans
// are dropped after collection, keeping the earlier detector.
const DETECTORS: Detector[] = [
  {
    category: "iban",
    pattern: /\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\b/g,
    valid: ibanValid,
  },
  {
    category: "credit-card",
    // 13-19 digits, optionally grouped by single spaces or dashes.
    pattern: /\b[2-6](?:[ -]?\d){12,18}\b/g,
    valid: (match) => {
      const digits = match.replace(/[ -]/g, "");
      return digits.length >= 13 && digits.length <= 19 && luhnValid(digits);
    },
  },
  {
    category: "ssn",
    pattern: /\b(\d{3})-(\d{2})-(\d{4})\b/g,
    valid: (match) => {
      const [area, group, serial] = match.split("-") as [string, string, string];
      const areaNum = Number(area);
      return (
        areaNum !== 0 &&
        areaNum !== 666 &&
        areaNum < 900 &&
        group !== "00" &&
        serial !== "0000"
      );
    },
  },
  {
    category: "email",
    pattern: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
  },
  {
    category: "phone",
    // E.164, international grouped, and formatted NANP. A bare run
    // of digits is not a phone number here: order ids and
    // timestamps must survive.
    pattern:
      /(?:\+\d{7,15}\b|\+\d{1,3}(?:[\s.-]\d{2,4}){2,4}\b|(?:\+\d{1,3}[\s.-]?)?(?:\(\d{3}\)\s?|\d{3}[\s.-])\d{3}[\s.-]\d{4}\b)/g,
    valid: (match) => {
      const digits = match.replace(/\D/g, "");
      return digits.length >= 7 && digits.length <= 15;
    },
  },
];

/** All non-overlapping PII spans in one string, in text order. */
export function scanPiiText(text: string): Span[] {
  const spans: Span[] = [];
  for (const detector of DETECTORS) {
    detector.pattern.lastIndex = 0;
    for (const match of text.matchAll(detector.pattern)) {
      const value = match[0];
      if (detector.valid !== undefined && !detector.valid(value)) continue;
      const start = match.index;
      const end = start + value.length;
      if (spans.some((span) => start < span.end && end > span.start)) continue;
      spans.push({ category: detector.category, start, end });
    }
  }
  return spans.sort((a, b) => a.start - b.start);
}

function placeholder(category: PiiCategory): string {
  return `[PII:${category}]`;
}

/**
 * Mask PII in one string. Allowlisted categories pass through.
 * Returns the masked text and the spans found (all categories).
 */
export function maskPiiText(
  text: string,
  allow: readonly PiiCategory[] = [],
): { text: string; spans: Span[] } {
  const spans = scanPiiText(text);
  let masked = "";
  let cursor = 0;
  for (const span of spans) {
    if (allow.includes(span.category)) continue;
    masked += text.slice(cursor, span.start) + placeholder(span.category);
    cursor = span.end;
  }
  masked += text.slice(cursor);
  return { text: masked, spans };
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    return false;
  }
  const proto: unknown = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

/**
 * Scan validated tool arguments and apply the egress policy.
 * Strings anywhere in the tree (values and object keys) are
 * scanned; other JSON scalars pass through. In mask mode the
 * returned tree is a clone with placeholders substituted; in
 * block/audit mode the original reference is returned unchanged.
 *
 * Scan limits (depth, node count, cycles) fail closed: in block
 * and mask mode an unscannable tree blocks, because neither
 * "clean" nor "masked" could be honestly claimed. Audit mode
 * records `truncated` and lets the call through.
 */
export function guardPiiEgress(
  args: unknown,
  policy: NormalizedPiiEgressPolicy,
): PiiGuardResult {
  const summary = emptyPiiSummary(policy.mode);
  const byPath = new Map<string, PiiFinding>();
  let nodes = 0;
  let limitHit = false;
  const seen = new WeakSet<object>();

  const record = (path: string, category: PiiCategory): void => {
    const allowed = policy.allow.includes(category);
    if (allowed) {
      summary.allowedTotal += 1;
      summary.allowedByCategory[category] =
        (summary.allowedByCategory[category] ?? 0) + 1;
    } else {
      summary.total += 1;
      summary.byCategory[category] = (summary.byCategory[category] ?? 0) + 1;
    }
    const key = `${path}\u0000${category}`;
    const existing = byPath.get(key);
    if (existing !== undefined) {
      existing.count += 1;
    } else if (byPath.size < MAX_FINDINGS) {
      byPath.set(key, { path, category, count: 1, allowed });
    } else {
      summary.truncated = true;
    }
  };

  const walk = (value: unknown, path: string, depth: number): unknown => {
    nodes += 1;
    if (nodes > MAX_NODES || depth > MAX_DEPTH) {
      limitHit = true;
      return value;
    }
    if (typeof value === "string") {
      const { text, spans } = maskPiiText(value, policy.allow);
      for (const span of spans) record(path, span.category);
      return policy.mode === "mask" ? text : value;
    }
    if (Array.isArray(value)) {
      if (seen.has(value)) {
        limitHit = true;
        return value;
      }
      seen.add(value);
      const out = value.map((item, index) =>
        walk(item, `${path}[${index}]`, depth + 1),
      );
      seen.delete(value);
      return policy.mode === "mask" ? out : value;
    }
    if (isPlainObject(value)) {
      if (seen.has(value)) {
        limitHit = true;
        return value;
      }
      seen.add(value);
      const out: Record<string, unknown> = {};
      for (const [key, item] of Object.entries(value)) {
        const keySpans = scanPiiText(key);
        for (const span of keySpans) record(`${path}.(key)`, span.category);
        let outKey = key;
        if (policy.mode === "mask" && keySpans.length > 0) {
          outKey = maskPiiText(key, policy.allow).text;
          // A masked key can collide with a sibling; keep both.
          let suffix = 2;
          const base = outKey;
          while (Object.hasOwn(out, outKey)) {
            outKey = `${base}#${suffix}`;
            suffix += 1;
          }
        }
        // Finding paths must never echo a PII-bearing key itself.
        const pathKey =
          keySpans.length > 0 ? maskPiiText(key).text : key;
        out[outKey] = walk(item, `${path}.${pathKey}`, depth + 1);
      }
      seen.delete(value);
      return policy.mode === "mask" ? out : value;
    }
    return value;
  };

  const guarded = walk(args, "$", 0);
  summary.findings = [...byPath.values()];
  if (limitHit) summary.truncated = true;

  const blocked =
    (policy.mode === "block" && summary.total > 0) ||
    (limitHit && policy.mode !== "audit");
  summary.verdict = blocked
    ? "blocked"
    : summary.total === 0
      ? summary.allowedTotal > 0
        ? "allowed"
        : "clean"
      : policy.mode === "mask"
        ? "masked"
        : "audited";

  return { args: policy.mode === "mask" && !blocked ? guarded : args, summary, blocked };
}
