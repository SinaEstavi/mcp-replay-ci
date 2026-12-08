#!/usr/bin/env node
import { realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";
import { parseFaultList } from "./chaos.js";
import { runDemo } from "./demo.js";
import { formatInspectSummary, inspectCassetteFile } from "./inspect.js";
import { parseProtocolProfile } from "./protocol.js";
import { redactPath, redactString } from "./redact.js";
import { startHttpRecorderProxy } from "./proxy.js";
import { startHttpReplayServer } from "./replay.js";
import { recordStdioProcess, replayStdioStream } from "./stdio.js";
import {
  FAULT_NAMES,
  TOOL_VERSION,
  type OutputFormat,
  type ProtocolProfile,
} from "./types.js";
import { formatVerifyReport, verifyCassetteFile } from "./verify.js";

const HELP_TEXT = `mcp-replay-ci v${TOOL_VERSION}
Zero-dependency, offline MCP cassette recorder, deterministic replayer, chaos injector, and CI verifier.

Usage:
  mcp-replay-ci <command> [options]

Commands:
  demo                        Run a self-contained <2s local demo (zero API keys, 127.0.0.1)
  record                      Record an MCP Streamable-HTTP or stdio session to .mcpreplay.jsonl
  replay <cassette>           Deterministically replay a recorded cassette (HTTP or --stdio)
  verify <cassette...>        Run CI assertions (redaction, tool order, token budgets, schema, idempotency)
  inspect <cassette>          Print cassette summary (frames, methods, tools, faults, token estimates)

Global Options:
  -h, --help                  Show help
  -v, --version               Print version

Protocol Profiles:
  Default:                    2025-11-25 (stable MCP Streamable-HTTP & stdio)
  --experimental-spec 2026-07-28
                              Dated spec snapshot (2026-07-28 draft as of 2026-12-08):
                              SEP-2567, SEP-2575, SEP-2243, SEP-2322, SEP-2549

Chaos Faults (--fault <name[:param]>):
  ${FAULT_NAMES.join(", ")}

Examples:
  mcp-replay-ci demo
  mcp-replay-ci record --target http://127.0.0.1:8080/mcp --out session.mcpreplay.jsonl
  mcp-replay-ci record --stdio --out stdio.mcpreplay.jsonl -- node my-mcp-server.js
  mcp-replay-ci replay session.mcpreplay.jsonl --port 8787 --fault session-404
  mcp-replay-ci verify session.mcpreplay.jsonl --expect-tools create_invoice --max-total-tokens 1024
  mcp-replay-ci inspect session.mcpreplay.jsonl
`;

function splitAtDoubleDash(argv: string[]): { own: string[]; passthrough: string[] } {
  const idx = argv.indexOf("--");
  if (idx === -1) {
    return { own: argv, passthrough: [] };
  }
  return {
    own: argv.slice(0, idx),
    passthrough: argv.slice(idx + 1),
  };
}

function parsePositiveInt(raw: string | undefined, flagName: string): number | undefined {
  if (raw === undefined) return undefined;
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) {
    throw new Error(`Invalid integer for ${flagName}: "${raw}".`);
  }
  const n = Number.parseInt(trimmed, 10);
  if (!Number.isSafeInteger(n) || n < 0) {
    throw new Error(`Invalid integer for ${flagName}: "${raw}".`);
  }
  return n;
}

function parsePort(raw: string | undefined): number {
  const n = parsePositiveInt(raw, "--port") ?? 0;
  if (n > 65535) {
    throw new Error(`Invalid port for --port: "${raw}". Expected 0..65535.`);
  }
  return n;
}

function normalizeNegativeOptionValues(
  argv: string[],
  optionNames: ReadonlySet<string>,
): string[] {
  const out: string[] = [];
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]!;
    if (arg === "--") {
      out.push(...argv.slice(i));
      break;
    }
    if (optionNames.has(arg) && i + 1 < argv.length) {
      const next = argv[i + 1]!;
      if (/^-\d/.test(next)) {
        out.push(`${arg}=${next}`);
        i++;
        continue;
      }
    }
    out.push(arg);
  }
  return out;
}

function parseCsv(raw: string | undefined): string[] | undefined {
  if (raw === undefined) return undefined;
  if (raw.trim() === "") return [];
  return raw
    .split(",")
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
}

function parseErrorCodes(rawList: string[] | undefined): number[] {
  if (!rawList || rawList.length === 0) return [];
  const out: number[] = [];
  for (const item of rawList) {
    for (const part of item.split(",")) {
      const trimmed = part.trim();
      if (!trimmed) continue;
      if (!/^-?\d+$/.test(trimmed)) {
        throw new Error(`Invalid JSON-RPC error code "${trimmed}".`);
      }
      const code = Number.parseInt(trimmed, 10);
      if (!Number.isSafeInteger(code)) {
        throw new Error(`Invalid JSON-RPC error code "${trimmed}".`);
      }
      out.push(code);
    }
  }
  return out;
}

function parseOutputFormat(raw: string | undefined): OutputFormat {
  if (!raw || raw === "text") return "text";
  if (raw === "json" || raw === "github") return raw;
  throw new Error(`Unsupported --format "${raw}". Expected text, json, or github.`);
}

async function cmdDemo(argv: string[]): Promise<number> {
  const { values } = parseArgs({
    args: argv,
    options: {
      keep: { type: "boolean", default: false },
      "out-dir": { type: "string" },
      json: { type: "boolean", default: false },
      help: { type: "boolean", short: "h", default: false },
    },
    allowPositionals: false,
  });

  if (values.help) {
    process.stdout.write(
      `Usage: mcp-replay-ci demo [--keep] [--out-dir <dir>] [--json]\n`,
    );
    return 0;
  }

  const summary = await runDemo({
    keep: values.keep,
    outputDir: values["out-dir"],
  });

  if (values.json) {
    process.stdout.write(`${JSON.stringify(summary, null, 2)}\n`);
  } else {
    process.stdout.write(`${summary.lines.join("\n")}\n`);
  }
  return summary.passed ? 0 : 1;
}

async function cmdRecord(argv: string[]): Promise<number> {
  const { own, passthrough } = splitAtDoubleDash(argv);
  const { values } = parseArgs({
    args: own,
    options: {
      target: { type: "string" },
      out: { type: "string", short: "o" },
      host: { type: "string", default: "127.0.0.1" },
      port: { type: "string" },
      stdio: { type: "boolean", default: false },
      fault: { type: "string", multiple: true },
      "experimental-spec": { type: "string" },
      "redact-header": { type: "string", multiple: true },
      "redact-field": { type: "string", multiple: true },
      "allow-unredacted": { type: "boolean", default: false },
      help: { type: "boolean", short: "h", default: false },
    },
    allowPositionals: false,
  });

  if (values.help) {
    process.stdout.write(
      `Usage:\n` +
        `  mcp-replay-ci record --target <url> --out <file.mcpreplay.jsonl> [--port <n>] [--fault <name>] [--experimental-spec 2026-07-28]\n` +
        `  mcp-replay-ci record --stdio --out <file.mcpreplay.jsonl> -- <command> [args...]\n`,
    );
    return 0;
  }

  if (!values.out) {
    throw new Error("Missing required option --out <file.mcpreplay.jsonl>.");
  }

  const protocolProfile: ProtocolProfile = parseProtocolProfile(
    values["experimental-spec"],
  );
  const redaction = {
    extraHeaders: values["redact-header"],
    extraFields: values["redact-field"],
    allowUnredacted: values["allow-unredacted"],
  };

  if (values.stdio) {
    if (passthrough.length === 0) {
      throw new Error(
        "Missing target command for --stdio mode. Provide command after `--`, e.g. `-- node server.js`.",
      );
    }
    const [command, ...cmdArgs] = passthrough;
    const result = await recordStdioProcess({
      command: command!,
      args: cmdArgs,
      outFile: values.out,
      protocolProfile,
      redaction,
    });
    process.stderr.write(
      `Recorded ${result.cassette.exchanges.length} stdio exchanges to ${values.out} (${result.cassette.header.redactionCount} redactions).\n`,
    );
    return result.exitCode;
  }

  if (!values.target) {
    throw new Error(
      "Missing required option --target <url> for HTTP recording (or pass --stdio).",
    );
  }

  const faults = parseFaultList(values.fault);
  const port = parsePort(values.port);

  const proxy = await startHttpRecorderProxy({
    targetUrl: values.target,
    outFile: values.out,
    host: values.host,
    port,
    protocolProfile,
    faults,
    redaction,
  });

  const safeTargetDisplay = values["allow-unredacted"]
    ? values.target
    : redactPath(redactString(values.target).value).value ?? values.target;
  process.stdout.write(
    `Recording proxy listening on ${proxy.url} -> ${safeTargetDisplay}\n` +
      `Profile: ${protocolProfile} | Output: ${values.out} | Redaction: ${values["allow-unredacted"] ? "DISABLED" : "ON"}\n` +
      `Press Ctrl+C to flush cassette and stop.\n`,
  );

  await new Promise<void>((resolve) => {
    const shutdown = async (): Promise<void> => {
      process.off("SIGINT", shutdown);
      process.off("SIGTERM", shutdown);
      const cassette = await proxy.close();
      process.stdout.write(
        `\nFlushed ${cassette.exchanges.length} exchanges to ${values.out} (${cassette.header.redactionCount} redactions).\n`,
      );
      resolve();
    };
    process.on("SIGINT", shutdown);
    process.on("SIGTERM", shutdown);
  });

  return 0;
}

async function cmdReplay(argv: string[]): Promise<number> {
  const { values, positionals } = parseArgs({
    args: argv,
    options: {
      host: { type: "string", default: "127.0.0.1" },
      port: { type: "string" },
      stdio: { type: "boolean", default: false },
      fault: { type: "string", multiple: true },
      "experimental-spec": { type: "string" },
      help: { type: "boolean", short: "h", default: false },
    },
    allowPositionals: true,
  });

  if (values.help) {
    process.stdout.write(
      `Usage:\n` +
        `  mcp-replay-ci replay <cassette.mcpreplay.jsonl> [--port <n>] [--fault <name[:param]>] [--experimental-spec 2026-07-28]\n` +
        `  mcp-replay-ci replay <cassette.mcpreplay.jsonl> --stdio\n`,
    );
    return 0;
  }

  const cassettePath = positionals[0];
  if (!cassettePath) {
    throw new Error("Missing required <cassette> path argument.");
  }

  if (values.stdio) {
    await replayStdioStream({ cassettePath });
    return 0;
  }

  const faults = parseFaultList(values.fault);
  const port = parsePort(values.port);
  const protocolProfile = values["experimental-spec"]
    ? parseProtocolProfile(values["experimental-spec"])
    : undefined;

  const replay = await startHttpReplayServer({
    cassettePath,
    host: values.host,
    port,
    protocolProfile,
    faults,
  });

  process.stdout.write(
    `Deterministic replay server listening on ${replay.url}\n` +
      `Cassette: ${cassettePath} | Faults: ${faults.length > 0 ? faults.map((f) => f.name).join(", ") : "none"}\n` +
      `Press Ctrl+C to stop.\n`,
  );

  await new Promise<void>((resolve) => {
    const shutdown = async (): Promise<void> => {
      process.off("SIGINT", shutdown);
      process.off("SIGTERM", shutdown);
      await replay.close();
      resolve();
    };
    process.on("SIGINT", shutdown);
    process.on("SIGTERM", shutdown);
  });

  return 0;
}

async function cmdVerify(argv: string[]): Promise<number> {
  const normalizedArgv = normalizeNegativeOptionValues(
    argv,
    new Set(["--allow-error-code"]),
  );
  const { values, positionals } = parseArgs({
    args: normalizedArgv,
    options: {
      format: { type: "string", default: "text" },
      "expect-tools": { type: "string" },
      "expect-methods": { type: "string" },
      "max-response-tokens": { type: "string" },
      "max-total-tokens": { type: "string" },
      baseline: { type: "string" },
      "check-redaction": { type: "boolean", default: true },
      "no-check-redaction": { type: "boolean", default: false },
      "allow-unredacted": { type: "boolean", default: false },
      "allow-errors": { type: "boolean", default: false },
      "allow-error-code": { type: "string", multiple: true },
      "no-check-schema": { type: "boolean", default: false },
      "no-check-idempotency": { type: "boolean", default: false },
      "no-check-protocol": { type: "boolean", default: false },
      help: { type: "boolean", short: "h", default: false },
    },
    allowPositionals: true,
  });

  if (values.help) {
    process.stdout.write(
      `Usage: mcp-replay-ci verify <cassette...> [options]\n` +
        `Options:\n` +
        `  --format text|json|github\n` +
        `  --expect-tools <tool1,tool2,...>\n` +
        `  --expect-methods <m1,m2,...>\n` +
        `  --max-response-tokens <n>\n` +
        `  --max-total-tokens <n>\n` +
        `  --baseline <baseline.mcpreplay.jsonl>\n` +
        `  --check-redaction / --no-check-redaction\n` +
        `  --allow-unredacted\n` +
        `  --allow-errors\n` +
        `  --allow-error-code <code[,code]>\n` +
        `  --no-check-schema / --no-check-idempotency / --no-check-protocol\n`,
    );
    return 0;
  }

  if (positionals.length === 0) {
    throw new Error("Missing required <cassette> file path.");
  }

  const format = parseOutputFormat(values.format);
  const verifyOptions = {
    checkRedaction: values["no-check-redaction"] ? false : values["check-redaction"],
    allowUnredacted: values["allow-unredacted"],
    allowErrors: values["allow-errors"],
    allowErrorCodes: parseErrorCodes(values["allow-error-code"]),
    expectTools: parseCsv(values["expect-tools"]),
    expectMethods: parseCsv(values["expect-methods"]),
    maxResponseTokens: parsePositiveInt(
      values["max-response-tokens"],
      "--max-response-tokens",
    ),
    maxTotalTokens: parsePositiveInt(
      values["max-total-tokens"],
      "--max-total-tokens",
    ),
    baselinePath: values.baseline,
    checkSchema: !values["no-check-schema"],
    checkIdempotency: !values["no-check-idempotency"],
    checkProtocol: !values["no-check-protocol"],
  };

  let allPassed = true;
  const results = positionals.map((filePath) => {
    const res = verifyCassetteFile(filePath, verifyOptions);
    if (!res.passed) {
      allPassed = false;
    }
    return res;
  });

  if (format === "json") {
    process.stdout.write(
      `${JSON.stringify(results.length === 1 ? results[0] : results, null, 2)}\n`,
    );
  } else {
    for (const res of results) {
      process.stdout.write(`${formatVerifyReport(res, format)}\n`);
    }
  }

  return allPassed ? 0 : 1;
}

async function cmdInspect(argv: string[]): Promise<number> {
  const { values, positionals } = parseArgs({
    args: argv,
    options: {
      format: { type: "string", default: "text" },
      help: { type: "boolean", short: "h", default: false },
    },
    allowPositionals: true,
  });

  if (values.help) {
    process.stdout.write(
      `Usage: mcp-replay-ci inspect <cassette.mcpreplay.jsonl> [--format text|json]\n`,
    );
    return 0;
  }

  const cassettePath = positionals[0];
  if (!cassettePath) {
    throw new Error("Missing required <cassette> file path.");
  }

  const fmt = values.format === "json" ? "json" : values.format === "text" ? "text" : null;
  if (!fmt) {
    throw new Error(`Unsupported --format "${values.format}". Expected text or json.`);
  }

  const summary = inspectCassetteFile(cassettePath);
  process.stdout.write(`${formatInspectSummary(summary, fmt)}\n`);
  return 0;
}

export async function runCli(argv: string[]): Promise<number> {
  const [command, ...rest] = argv;

  if (!command || command === "-h" || command === "--help" || command === "help") {
    process.stdout.write(HELP_TEXT);
    return 0;
  }

  if (command === "-v" || command === "--version" || command === "version") {
    process.stdout.write(`${TOOL_VERSION}\n`);
    return 0;
  }

  try {
    switch (command) {
      case "demo":
        return await cmdDemo(rest);
      case "record":
        return await cmdRecord(rest);
      case "replay":
        return await cmdReplay(rest);
      case "verify":
        return await cmdVerify(rest);
      case "inspect":
        return await cmdInspect(rest);
      default:
        process.stderr.write(
          `Unknown command "${command}". Run "mcp-replay-ci --help" for usage.\n`,
        );
        return 2;
    }
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    process.stderr.write(`Error: ${message}\n`);
    return 2;
  }
}

const isDirectExecution = ((): boolean => {
  if (!process.argv[1]) return false;
  try {
    return realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
})();

if (isDirectExecution) {
  runCli(process.argv.slice(2)).then(
    (code) => {
      process.exitCode = code;
    },
    (err) => {
      process.stderr.write(`Fatal error: ${err instanceof Error ? err.message : String(err)}\n`);
      process.exitCode = 1;
    },
  );
}
