import assert from "node:assert/strict";
import { describe, test } from "node:test";
import {
  CassetteRecorder,
  CassetteReplayer,
  ToolCallSandbox,
  ToolError,
  fingerprintCall,
  parseCassette,
  serializeCassette,
  type Schema,
  type ToolDefinition,
} from "../src/index.js";

const schema: Schema = {
  type: "object",
  required: ["id"],
  additionalProperties: true,
  properties: { id: { type: "string" } },
};

function sandboxWith(counter: { runs: number }): ToolCallSandbox {
  const sandbox = new ToolCallSandbox({
    costBudget: { perPrincipal: { maxMicroUnitsPerDay: 10_000 } },
  });
  const lookup: ToolDefinition = {
    name: "lookup",
    description: "Look up a record by id.",
    capabilities: ["read"],
    inputSchema: schema,
    price: { perCallMicroUnits: 250 },
    handler: (args) => {
      counter.runs += 1;
      return `record ${String(args["id"])}`;
    },
  };
  sandbox.register(lookup);
  return sandbox;
}

describe("cassette record-replay", () => {
  test("record then replay round-trips results without re-running the handler", async () => {
    const counter = { runs: 0 };
    const sandbox = sandboxWith(counter);
    const recorder = new CassetteRecorder(sandbox, { now: () => 1_700_000_000_000 });
    const live = await recorder.execute(
      "lookup",
      { id: "a" },
      { principal: "agent-1" },
    );
    await recorder.execute("lookup", { id: "b" }, { principal: "agent-1" });
    assert.equal(counter.runs, 2);

    const replayer = new CassetteReplayer(serializeCassette(recorder.cassette()));
    const replayed = await replayer.execute("lookup", { id: "a" });
    assert.equal(replayed.ok, true);
    assert.equal(replayed.output, live.output);
    assert.equal(replayed.decision, "allow");
    const second = await replayer.execute("lookup", { id: "b" });
    assert.equal(second.output, "record b");
    assert.equal(counter.runs, 2, "replay must not run the handler");
    replayer.assertExhausted();
    assert.equal(replayer.diffReport().clean, true);
  });

  test("replay charges no cost: the recording ledger is untouched", async () => {
    const counter = { runs: 0 };
    const sandbox = sandboxWith(counter);
    const recorder = new CassetteRecorder(sandbox);
    await recorder.execute("lookup", { id: "a" }, { principal: "agent-1" });
    assert.equal(sandbox.spendReport().totalMicroUnits, 250);

    const replayer = new CassetteReplayer(recorder.cassette());
    await replayer.execute("lookup", { id: "a" });
    assert.equal(sandbox.spendReport().totalMicroUnits, 250);
    assert.equal(sandbox.costLedger().length, 1);
  });

  test("secrets never land in the cassette and do not affect matching", async () => {
    const counter = { runs: 0 };
    const sandbox = sandboxWith(counter);
    const recorder = new CassetteRecorder(sandbox);
    await recorder.execute(
      "lookup",
      { id: "a", api_key: "short-secret-value" },
      { principal: "agent-1" },
    );
    const text = serializeCassette(recorder.cassette());
    assert.ok(!text.includes("short-secret-value"), "secret must not be stored");
    assert.ok(text.includes("[REDACTED:api-key]"));

    const replayer = new CassetteReplayer(text);
    // A rotated key still hits: matching is over redacted arguments.
    const replayed = await replayer.execute("lookup", {
      id: "a",
      api_key: "rotated-secret-value",
    });
    assert.equal(replayed.ok, true);
    assert.equal(
      fingerprintCall({ id: "a", api_key: "one" }),
      fingerprintCall({ api_key: "two", id: "a" }),
    );
  });

  test("denials are recorded with their named reason and replay as denials", async () => {
    const counter = { runs: 0 };
    const recorder = new CassetteRecorder(sandboxWith(counter));
    const live = await recorder.execute("shell", { cmd: "ls" });
    assert.equal(live.ok, false);
    assert.equal(live.errorCode, "TOOL_NOT_ALLOWED");

    const replayer = new CassetteReplayer(recorder.cassette());
    const replayed = await replayer.execute("shell", { cmd: "ls" });
    assert.equal(replayed.ok, false);
    assert.equal(replayed.decision, "deny");
    assert.equal(replayed.errorCode, "TOOL_NOT_ALLOWED");
    replayer.assertExhausted();
  });

  test("ordered miss denies with CASSETTE_MISS and names parameter drift", async () => {
    const counter = { runs: 0 };
    const recorder = new CassetteRecorder(sandboxWith(counter));
    await recorder.execute("lookup", { id: "a" }, { principal: "agent-1" });

    const replayer = new CassetteReplayer(recorder.cassette());
    const miss = await replayer.execute("lookup", { id: "drifted" });
    assert.equal(miss.ok, false);
    assert.equal(miss.errorCode, "CASSETTE_MISS");
    assert.match(miss.errorMessage ?? "", /parameter drift/);
    assert.match(miss.errorMessage ?? "", /real call not executed/);
    assert.equal(counter.runs, 1, "a miss must never fall through to a real call");

    const report = replayer.diffReport();
    assert.equal(report.matched, 0);
    assert.equal(report.misses.length, 1);
    assert.equal(report.misses[0]?.parameterDrift, true);
    assert.equal(report.misses[0]?.expected?.seq, 1);
    assert.equal(report.unconsumed.length, 1);
    assert.equal(report.clean, false);
    assert.throws(
      () => replayer.assertExhausted(),
      (error: unknown) =>
        error instanceof ToolError && error.code === "CASSETTE_INCOMPLETE",
    );
  });

  test("ordered mode rejects out-of-order calls; unordered matches any entry once", async () => {
    const counter = { runs: 0 };
    const recorder = new CassetteRecorder(sandboxWith(counter));
    await recorder.execute("lookup", { id: "a" }, { principal: "agent-1" });
    await recorder.execute("lookup", { id: "b" }, { principal: "agent-1" });
    const cassette = recorder.cassette();

    const ordered = new CassetteReplayer(cassette);
    const early = await ordered.execute("lookup", { id: "b" });
    assert.equal(early.errorCode, "CASSETTE_MISS");

    const unordered = new CassetteReplayer(cassette, { match: "unordered" });
    assert.equal((await unordered.execute("lookup", { id: "b" })).output, "record b");
    assert.equal((await unordered.execute("lookup", { id: "a" })).output, "record a");
    // Each entry replays at most once: a third identical call misses.
    const extra = await unordered.execute("lookup", { id: "a" });
    assert.equal(extra.errorCode, "CASSETTE_MISS");
    assert.match(extra.errorMessage ?? "", /no recorded entries remain/);
  });

  test("repeated identical calls need repeated entries and replay in sequence", async () => {
    const counter = { runs: 0 };
    const recorder = new CassetteRecorder(sandboxWith(counter));
    await recorder.execute("lookup", { id: "a" }, { principal: "agent-1" });
    await recorder.execute("lookup", { id: "a" }, { principal: "agent-1" });

    const replayer = new CassetteReplayer(recorder.cassette());
    assert.equal((await replayer.execute("lookup", { id: "a" })).auditSeq, 1);
    assert.equal((await replayer.execute("lookup", { id: "a" })).auditSeq, 2);
    replayer.assertExhausted();
  });

  test("unconsumed entries fail assertExhausted (agent stopped calling)", async () => {
    const counter = { runs: 0 };
    const recorder = new CassetteRecorder(sandboxWith(counter));
    await recorder.execute("lookup", { id: "a" }, { principal: "agent-1" });
    await recorder.execute("lookup", { id: "b" }, { principal: "agent-1" });

    const replayer = new CassetteReplayer(recorder.cassette());
    await replayer.execute("lookup", { id: "a" });
    const report = replayer.diffReport();
    assert.equal(report.matched, 1);
    assert.equal(report.unconsumed[0]?.seq, 2);
    assert.throws(
      () => replayer.assertExhausted(),
      (error: unknown) =>
        error instanceof ToolError &&
        error.code === "CASSETTE_INCOMPLETE" &&
        /1\/2 matched/.test(error.message),
    );
  });

  test("parseCassette fails closed on malformed or hand-edited fixtures", async () => {
    const counter = { runs: 0 };
    const recorder = new CassetteRecorder(sandboxWith(counter));
    await recorder.execute("lookup", { id: "a" }, { principal: "agent-1" });
    const good = recorder.cassette();
    assert.equal(parseCassette(serializeCassette(good)).entries.length, 1);

    const isInvalid = (error: unknown): boolean =>
      error instanceof ToolError && error.code === "CASSETTE_INVALID";
    assert.throws(() => parseCassette("not json"), isInvalid);
    assert.throws(() => parseCassette({ ...good, version: 2 }), isInvalid);
    assert.throws(
      () => parseCassette({ ...good, entries: [{ ...good.entries[0], seq: 7 }] }),
      isInvalid,
    );
    // Hand-editing recorded arguments without updating the
    // fingerprint is rejected, not silently unmatchable.
    assert.throws(
      () =>
        parseCassette({
          ...good,
          entries: [{ ...good.entries[0], args: { id: "tampered" } }],
        }),
      isInvalid,
    );
    assert.throws(
      () =>
        parseCassette({
          ...good,
          entries: [
            {
              ...good.entries[0],
              result: { ...good.entries[0]?.result, decision: "maybe" },
            },
          ],
        }),
      isInvalid,
    );
  });

  test("recorder entries are defensive copies", async () => {
    const counter = { runs: 0 };
    const recorder = new CassetteRecorder(sandboxWith(counter));
    await recorder.execute("lookup", { id: "a" }, { principal: "agent-1" });
    const copy = recorder.cassette();
    const entry = copy.entries[0];
    assert.ok(entry);
    entry.tool = "mutated";
    assert.equal(recorder.cassette().entries[0]?.tool, "lookup");
  });
});
