/**
 * Hand-written JSON-Schema-style argument validator.
 *
 * Deliberately a subset: types, required fields, string length bounds,
 * numeric ranges, array sizes, enums, patterns, and rejection of
 * additional properties. It exists so the sandbox can reject malformed
 * or over-privileged tool arguments before any handler runs, without a
 * runtime dependency.
 */

export type SchemaType = "string" | "number" | "integer" | "boolean" | "object" | "array";

export interface Schema {
  type?: SchemaType;
  required?: string[];
  properties?: Record<string, Schema>;
  /** When false, object keys not listed in `properties` are rejected. Default true. */
  additionalProperties?: boolean;
  minLength?: number;
  maxLength?: number;
  minimum?: number;
  maximum?: number;
  minItems?: number;
  maxItems?: number;
  items?: Schema;
  enum?: unknown[];
  pattern?: string;
}

export type ValidationCode =
  | "TYPE_MISMATCH"
  | "NOT_INTEGER"
  | "REQUIRED"
  | "ADDITIONAL_PROPERTY"
  | "TOO_SHORT"
  | "TOO_LONG"
  | "OUT_OF_RANGE"
  | "TOO_FEW_ITEMS"
  | "TOO_MANY_ITEMS"
  | "NOT_IN_ENUM"
  | "PATTERN_MISMATCH";

export interface ValidationIssue {
  path: string;
  code: ValidationCode;
  message: string;
}

function typeOf(value: unknown): string {
  if (value === null) return "null";
  if (Array.isArray(value)) return "array";
  return typeof value;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function validate(value: unknown, schema: Schema, path = "$"): ValidationIssue[] {
  const issues: ValidationIssue[] = [];

  if (schema.enum !== undefined) {
    const ok = schema.enum.some((candidate) => Object.is(candidate, value));
    if (!ok) {
      issues.push({
        path,
        code: "NOT_IN_ENUM",
        message: `${path} must be one of ${schema.enum.map((v) => JSON.stringify(v)).join(", ")}`,
      });
      return issues;
    }
  }

  if (schema.type !== undefined) {
    const actual = typeOf(value);
    if (schema.type === "integer") {
      if (actual !== "number") {
        issues.push({ path, code: "TYPE_MISMATCH", message: `${path} must be an integer, got ${actual}` });
        return issues;
      }
      if (!Number.isInteger(value)) {
        issues.push({ path, code: "NOT_INTEGER", message: `${path} must be an integer, got ${String(value)}` });
        return issues;
      }
    } else if (actual !== schema.type) {
      issues.push({ path, code: "TYPE_MISMATCH", message: `${path} must be ${schema.type}, got ${actual}` });
      return issues;
    }
  }

  if (typeof value === "string") {
    if (schema.minLength !== undefined && value.length < schema.minLength) {
      issues.push({
        path,
        code: "TOO_SHORT",
        message: `${path} must be at least ${schema.minLength} characters, got ${value.length}`,
      });
    }
    if (schema.maxLength !== undefined && value.length > schema.maxLength) {
      issues.push({
        path,
        code: "TOO_LONG",
        message: `${path} must be at most ${schema.maxLength} characters, got ${value.length}`,
      });
    }
    if (schema.pattern !== undefined && !new RegExp(schema.pattern).test(value)) {
      issues.push({ path, code: "PATTERN_MISMATCH", message: `${path} does not match pattern ${schema.pattern}` });
    }
  }

  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      issues.push({ path, code: "OUT_OF_RANGE", message: `${path} must be a finite number` });
    } else {
      if (schema.minimum !== undefined && value < schema.minimum) {
        issues.push({ path, code: "OUT_OF_RANGE", message: `${path} must be >= ${schema.minimum}, got ${value}` });
      }
      if (schema.maximum !== undefined && value > schema.maximum) {
        issues.push({ path, code: "OUT_OF_RANGE", message: `${path} must be <= ${schema.maximum}, got ${value}` });
      }
    }
  }

  if (Array.isArray(value)) {
    if (schema.minItems !== undefined && value.length < schema.minItems) {
      issues.push({
        path,
        code: "TOO_FEW_ITEMS",
        message: `${path} must have at least ${schema.minItems} items, got ${value.length}`,
      });
    }
    if (schema.maxItems !== undefined && value.length > schema.maxItems) {
      issues.push({
        path,
        code: "TOO_MANY_ITEMS",
        message: `${path} must have at most ${schema.maxItems} items, got ${value.length}`,
      });
    }
    if (schema.items !== undefined) {
      value.forEach((item, index) => {
        issues.push(...validate(item, schema.items as Schema, `${path}[${index}]`));
      });
    }
  }

  if (isPlainObject(value)) {
    for (const key of schema.required ?? []) {
      if (!(key in value)) {
        issues.push({ path: `${path}.${key}`, code: "REQUIRED", message: `${path}.${key} is required` });
      }
    }
    const properties = schema.properties ?? {};
    for (const [key, propSchema] of Object.entries(properties)) {
      if (key in value) {
        issues.push(...validate(value[key], propSchema, `${path}.${key}`));
      }
    }
    if (schema.additionalProperties === false) {
      for (const key of Object.keys(value)) {
        if (!(key in properties)) {
          issues.push({
            path: `${path}.${key}`,
            code: "ADDITIONAL_PROPERTY",
            message: `${path}.${key} is not an allowed property`,
          });
        }
      }
    }
  }

  return issues;
}
