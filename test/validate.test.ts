import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { validate, type Schema } from "../src/validate.js";

const schema: Schema = {
  type: "object",
  required: ["name", "count"],
  additionalProperties: false,
  properties: {
    name: { type: "string", minLength: 2, maxLength: 8, pattern: "^[a-z]+$" },
    count: { type: "integer", minimum: 1, maximum: 10 },
    ratio: { type: "number", minimum: 0, maximum: 1 },
    mode: { enum: ["fast", "safe"] },
    tags: { type: "array", maxItems: 3, items: { type: "string", maxLength: 4 } },
    flag: { type: "boolean" },
  },
};

function codes(value: unknown): string[] {
  return validate(value, schema).map((issue) => issue.code);
}

describe("validate", () => {
  test("accepts a conforming object", () => {
    assert.deepEqual(validate({ name: "abc", count: 3, mode: "fast", tags: ["ok"] }, schema), []);
  });

  test("rejects missing required fields", () => {
    assert.ok(codes({ count: 3 }).includes("REQUIRED"));
    assert.ok(codes({ name: "abc" }).includes("REQUIRED"));
  });

  test("rejects wrong types", () => {
    assert.ok(codes({ name: 42, count: 3 }).includes("TYPE_MISMATCH"));
    assert.ok(codes({ name: "abc", count: "3" }).includes("TYPE_MISMATCH"));
    assert.ok(codes({ name: "abc", count: 3, flag: "yes" }).includes("TYPE_MISMATCH"));
    assert.ok(codes("not-an-object").includes("TYPE_MISMATCH"));
  });

  test("rejects non-integer numbers for integer fields", () => {
    assert.ok(codes({ name: "abc", count: 2.5 }).includes("NOT_INTEGER"));
  });

  test("rejects string length violations", () => {
    assert.ok(codes({ name: "a", count: 3 }).includes("TOO_SHORT"));
    assert.ok(codes({ name: "abcdefghi", count: 3 }).includes("TOO_LONG"));
  });

  test("rejects pattern mismatches", () => {
    assert.ok(codes({ name: "ABC", count: 3 }).includes("PATTERN_MISMATCH"));
  });

  test("rejects out-of-range numbers", () => {
    assert.ok(codes({ name: "abc", count: 0 }).includes("OUT_OF_RANGE"));
    assert.ok(codes({ name: "abc", count: 11 }).includes("OUT_OF_RANGE"));
    assert.ok(codes({ name: "abc", count: 3, ratio: 1.5 }).includes("OUT_OF_RANGE"));
    assert.ok(codes({ name: "abc", count: 3, ratio: Number.NaN }).includes("OUT_OF_RANGE"));
  });

  test("rejects values outside the enum", () => {
    assert.ok(codes({ name: "abc", count: 3, mode: "wild" }).includes("NOT_IN_ENUM"));
  });

  test("rejects additional properties", () => {
    assert.ok(codes({ name: "abc", count: 3, admin: true }).includes("ADDITIONAL_PROPERTY"));
  });

  test("rejects oversized arrays and bad items", () => {
    assert.ok(codes({ name: "abc", count: 3, tags: ["a", "b", "c", "d"] }).includes("TOO_MANY_ITEMS"));
    assert.ok(codes({ name: "abc", count: 3, tags: ["toolong"] }).includes("TOO_LONG"));
    assert.ok(codes({ name: "abc", count: 3, tags: [7] }).includes("TYPE_MISMATCH"));
  });

  test("reports paths for nested issues", () => {
    const issues = validate({ name: "abc", count: 3, tags: ["ok", "toolong"] }, schema);
    assert.equal(issues[0]?.path, "$.tags[1]");
  });
});
