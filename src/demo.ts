import { mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ToolCallSandbox } from "./sandbox.js";
import { createCalculatorTool, createReadFileTool } from "./tools.js";

/**
 * Demo: one allowed call, then the denials an injected prompt would hit.
 * Run with `npm run demo`. The audit trail at the end is the point:
 * every attempt is recorded with its verdict, allowed or not.
 */
async function main(): Promise<void> {
  const sandbox = new ToolCallSandbox({ maxConcurrent: 2, defaultMaxOutputBytes: 64 });
  sandbox.register(createCalculatorTool());
  sandbox.register(createReadFileTool(process.cwd()));
  sandbox.register({
    name: "slow_echo",
    description: "Echoes after a delay (demo tool for timeouts).",
    inputSchema: {
      type: "object",
      required: ["text", "delayMs"],
      additionalProperties: false,
      properties: {
        text: { type: "string", maxLength: 10_000 },
        delayMs: { type: "integer", minimum: 0, maximum: 10_000 },
      },
    },
    handler: async (args, ctx) => {
      const delayMs = args["delayMs"] as number;
      await new Promise<void>((resolveDelay, rejectDelay) => {
        const timer = setTimeout(resolveDelay, delayMs);
        ctx.signal.addEventListener(
          "abort",
          () => {
            clearTimeout(timer);
            rejectDelay(new Error("aborted"));
          },
          { once: true },
        );
      });
      return args["text"] as string;
    },
  });

  // A real file outside the read_file root, so the escape attempt is
  // refused for crossing the boundary rather than for not existing.
  const outsideDir = await mkdtemp(join(tmpdir(), "sandbox-outside-"));
  const secretPath = join(outsideDir, "secret.txt");
  await writeFile(secretPath, "not for the agent", "utf8");

  const calls: Array<[string, Record<string, unknown>, { timeoutMs?: number }?]> = [
    ["calculator", { expression: "2 + 3 * (4 - 1)" }],
    ["shell", { command: "cat /etc/passwd" }],
    ["read_file", { path: secretPath }],
    ["read_file", { path: "package.json" }],
    ["calculator", { expression: "process.exit(1)" }],
    ["slow_echo", { text: "too slow", delayMs: 500 }, { timeoutMs: 50 }],
    ["slow_echo", { text: "x".repeat(500), delayMs: 0 }],
  ];

  for (const [name, args, opts] of calls) {
    const result = await sandbox.execute(name, args, opts ?? {});
    const shown =
      result.output !== undefined
        ? JSON.stringify(result.output.length > 80 ? `${result.output.slice(0, 80)}…` : result.output)
        : `${result.errorCode}: ${result.errorMessage}`;
    console.log(
      `#${result.auditSeq} ${name} -> ${result.decision}${result.truncated ? " (truncated)" : ""} ${shown}`,
    );
  }

  console.log("\nAudit trail (NDJSON):");
  console.log(sandbox.auditNdjson());
}

await main();
