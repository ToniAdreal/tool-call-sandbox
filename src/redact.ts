/**
 * Secret redaction for tool outputs, error messages, and audit text.
 *
 * Two layers, applied in order:
 *   1. Known credential shapes — PEM private-key blocks, Bearer
 *      tokens, `sk-`-style API keys, Stripe-style live/test keys,
 *      AWS access key ids, GitHub tokens, and `key = value`
 *      assignments for secret-named fields.
 *   2. A high-entropy heuristic for opaque tokens that match no
 *      known shape, guarded so ordinary identifiers survive:
 *      UUIDs and pure-hex digests (SHA-256 hashes, git SHAs) are
 *      never touched, and a candidate must be long, mix character
 *      classes, and clear an entropy floor.
 *
 * Placeholders keep the category (`[REDACTED:api-key]`) so a model
 * reading the output can tell something was removed and what kind
 * of thing it was, without seeing the value. Counts are reported
 * per category; the original text is never retained.
 *
 * This is shape-and-entropy heuristics, not complete DLP: a secret
 * with an unusual shape, split across lines, or encoded can pass.
 * It is a safety net for the common leak paths, not a guarantee.
 */

export type RedactionCategory =
  | "private-key"
  | "bearer-token"
  | "api-key"
  | "aws-access-key"
  | "github-token"
  | "high-entropy";

export type RedactionMode = "strict" | "off";

/** Redaction accounting: total plus per-category counts, never values. */
export interface RedactionSummary {
  mode: RedactionMode;
  total: number;
  byCategory: Partial<Record<RedactionCategory, number>>;
}

export interface RedactionResult {
  text: string;
  summary: RedactionSummary;
}

export function emptyRedactionSummary(mode: RedactionMode): RedactionSummary {
  return { mode, total: 0, byCategory: {} };
}

export function mergeRedactionSummaries(
  into: RedactionSummary,
  from: RedactionSummary,
): RedactionSummary {
  into.total += from.total;
  for (const [category, count] of Object.entries(from.byCategory)) {
    const key = category as RedactionCategory;
    into.byCategory[key] = (into.byCategory[key] ?? 0) + (count ?? 0);
  }
  return into;
}

function placeholder(category: RedactionCategory): string {
  return `[REDACTED:${category}]`;
}

/** Shannon entropy in bits per character. */
function shannonEntropy(token: string): number {
  const counts = new Map<string, number>();
  for (const ch of token) counts.set(ch, (counts.get(ch) ?? 0) + 1);
  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / token.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

const UUID_SHAPE =
  /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;
const PURE_HEX = /^[0-9a-fA-F]+$/;

/**
 * High-entropy guard. A candidate token is treated as a secret only
 * when it is at least 32 characters, is neither a UUID nor a pure
 * hex digest, mixes at least three character classes (lower, upper,
 * digit, symbol), and clears 4.2 bits/char of Shannon entropy.
 * Ordinary ids (UUIDs, hashes, slugs, timestamps) fail at least one
 * guard and pass through untouched.
 */
function looksLikeOpaqueSecret(token: string): boolean {
  if (token.length < 32) return false;
  if (UUID_SHAPE.test(token)) return false;
  if (PURE_HEX.test(token)) return false;
  let classes = 0;
  if (/[a-z]/.test(token)) classes += 1;
  if (/[A-Z]/.test(token)) classes += 1;
  if (/[0-9]/.test(token)) classes += 1;
  if (/[+/=_-]/.test(token)) classes += 1;
  if (classes < 3) return false;
  return shannonEntropy(token) >= 4.2;
}

interface ShapeRule {
  category: RedactionCategory;
  pattern: RegExp;
  /** Build the replacement from the match; default is the bare placeholder. */
  replace?: (match: string, ...groups: string[]) => string;
  /** Leave the match untouched and uncounted (already a placeholder). */
  skip?: (match: string, ...groups: string[]) => boolean;
}

// Order matters: structured blocks first, then prefixed tokens, then
// named assignments, then the entropy heuristic over what remains.
// Placeholders contain no token characters the later rules match, so
// a redacted span is never counted twice.
const SHAPE_RULES: ShapeRule[] = [
  {
    category: "private-key",
    // Whole PEM block; an unterminated block is redacted to end of
    // text rather than left half-exposed.
    pattern:
      /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)/g,
  },
  {
    category: "bearer-token",
    pattern: /\bBearer\s+[A-Za-z0-9._~+/=-]{8,}/gi,
    replace: () => `Bearer ${placeholder("bearer-token")}`,
  },
  {
    category: "github-token",
    pattern: /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/g,
  },
  {
    category: "aws-access-key",
    pattern: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
  },
  {
    category: "api-key",
    // OpenAI/Anthropic-style sk- keys (incl. sk-ant-/sk-proj-) and
    // Stripe-style sk_live_/rk_test_ keys.
    pattern:
      /\b(?:sk-(?:ant-|proj-)?[A-Za-z0-9_-]{16,}|[sr]k_(?:live|test)_[A-Za-z0-9]{16,})\b/g,
  },
  {
    category: "api-key",
    // Secret-named assignment: api_key=..., "access_token": "...",
    // password: ... The field name survives; the value does not.
    pattern:
      /\b(api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|secret|password|passwd)\b("?)(\s*[:=]\s*"?)([^\s",}\]]{8,})/gi,
    replace: (_match, field, quote, separator) =>
      `${field}${quote}${separator}${placeholder("api-key")}${separator.endsWith('"') ? '"' : ""}`,
    // `api_key=[REDACTED:api-key]` was already scrubbed by an
    // earlier shape rule; do not count the placeholder again.
    skip: (_match, _field, _quote, _separator, value) =>
      value.startsWith("[REDACTED:"),
  },
];

const TOKEN_CANDIDATE = /[A-Za-z0-9][A-Za-z0-9+/=_-]{31,}/g;

/**
 * Redact secrets from `text`. Returns the scrubbed text and a
 * count-only summary. Pure: the input string is not retained.
 */
export function redactSecrets(text: string): RedactionResult {
  const summary = emptyRedactionSummary("strict");
  const count = (category: RedactionCategory): void => {
    summary.total += 1;
    summary.byCategory[category] = (summary.byCategory[category] ?? 0) + 1;
  };

  let scrubbed = text;
  for (const rule of SHAPE_RULES) {
    scrubbed = scrubbed.replace(rule.pattern, (match, ...groups: string[]) => {
      if (rule.skip?.(match, ...groups)) return match;
      count(rule.category);
      return rule.replace
        ? rule.replace(match, ...groups)
        : placeholder(rule.category);
    });
  }
  scrubbed = scrubbed.replace(TOKEN_CANDIDATE, (token) => {
    if (!looksLikeOpaqueSecret(token)) return token;
    count("high-entropy");
    return placeholder("high-entropy");
  });

  return { text: scrubbed, summary };
}
