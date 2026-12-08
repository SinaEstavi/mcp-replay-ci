import { spawn } from "node:child_process";
import type { Readable, Writable } from "node:stream";
import { StringDecoder } from "node:string_decoder";
import { CassetteRecorder, readCassetteFile } from "./cassette.js";
import { extractJsonRpcInfo } from "./protocol.js";
import {
  DEFAULT_PROTOCOL_PROFILE,
  type Cassette,
  type CassetteExchange,
  type ProtocolProfile,
  type RedactionOptions,
  type TokenCounter,
} from "./types.js";

/**
 * Incremental newline-delimited JSON-RPC 2.0 framer for MCP stdio transport.
 * Safely handles UTF-8 multi-byte boundaries, partial chunk reads, CRLF/LF,
 * and multiple messages delivered in a single buffer.
 */
export class JsonRpcLineFramer {
  private readonly decoder = new StringDecoder("utf8");
  private buffer = "";

  feed(chunk: Buffer | string): Array<{ ok: true; message: unknown; raw: string } | { ok: false; raw: string; error: string }> {
    const text = typeof chunk === "string" ? chunk : this.decoder.write(chunk);
    this.buffer += text;
    return this.drainLines(false);
  }

  flush(): Array<{ ok: true; message: unknown; raw: string } | { ok: false; raw: string; error: string }> {
    const tail = this.decoder.end();
    if (tail) {
      this.buffer += tail;
    }
    return this.drainLines(true);
  }

  private drainLines(includeRemainder: boolean): Array<{ ok: true; message: unknown; raw: string } | { ok: false; raw: string; error: string }> {
    const results: Array<{ ok: true; message: unknown; raw: string } | { ok: false; raw: string; error: string }> = [];

    let newlineIdx = this.buffer.indexOf("\n");
    while (newlineIdx !== -1) {
      let line = this.buffer.slice(0, newlineIdx);
      this.buffer = this.buffer.slice(newlineIdx + 1);
      if (line.endsWith("\r")) {
        line = line.slice(0, -1);
      }
      if (line.trim().length > 0) {
        results.push(parseLine(line));
      }
      newlineIdx = this.buffer.indexOf("\n");
    }

    if (includeRemainder) {
      let line = this.buffer;
      this.buffer = "";
      if (line.endsWith("\r")) {
        line = line.slice(0, -1);
      }
      if (line.trim().length > 0) {
        results.push(parseLine(line));
      }
    }

    return results;
  }
}

function parseLine(raw: string): { ok: true; message: unknown; raw: string } | { ok: false; raw: string; error: string } {
  try {
    return { ok: true, message: JSON.parse(raw), raw };
  } catch (err) {
    return {
      ok: false,
      raw,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

export function encodeJsonRpcLine(message: unknown): string {
  return `${JSON.stringify(message)}\n`;
}

export interface StdioRecordOptions {
  command: string;
  args?: string[];
  outFile: string;
  protocolProfile?: ProtocolProfile;
  redaction?: RedactionOptions;
  tokenCounter?: TokenCounter;
  input?: Readable;
  output?: Writable;
  stderr?: Writable;
  env?: NodeJS.ProcessEnv;
  cwd?: string;
}

export interface StdioRecordResult {
  exitCode: number;
  cassette: Cassette;
}

interface PendingStdioRequest {
  request: unknown;
  method?: string;
  toolName?: string;
  startedAt: number;
}

/**
 * Wraps an MCP stdio server command, transparently relaying JSON-RPC messages
 * while recording a redacted `.mcpreplay.jsonl` cassette.
 */
export async function recordStdioProcess(
  options: StdioRecordOptions,
): Promise<StdioRecordResult> {
  const protocolProfile = options.protocolProfile ?? DEFAULT_PROTOCOL_PROFILE;
  const input = options.input ?? process.stdin;
  const output = options.output ?? process.stdout;
  const errOut = options.stderr ?? process.stderr;

  const recorder = new CassetteRecorder({
    filePath: options.outFile,
    protocolProfile,
    transport: "stdio",
    redaction: options.redaction,
    tokenCounter: options.tokenCounter,
    metadata: {
      command: options.command,
    },
  });

  const child = spawn(options.command, options.args ?? [], {
    stdio: ["pipe", "pipe", "pipe"],
    env: options.env ?? process.env,
    cwd: options.cwd,
  });

  const inFramer = new JsonRpcLineFramer();
  const outFramer = new JsonRpcLineFramer();
  const pending = new Map<string, PendingStdioRequest>();

  const handleClientFrames = (
    frames: ReturnType<JsonRpcLineFramer["feed"]>,
  ): void => {
    for (const frame of frames) {
      if (!frame.ok) continue;
      const info = extractJsonRpcInfo(frame.message);
      if (info.isNotification) {
        recorder.record({
          transport: "stdio",
          protocolProfile,
          direction: "client->server",
          method: info.method,
          toolName: info.toolName,
          request: frame.message,
          latencyMs: 0,
        });
      } else if (info.id !== undefined && info.id !== null) {
        pending.set(String(info.id), {
          request: frame.message,
          method: info.method,
          toolName: info.toolName,
          startedAt: Date.now(),
        });
      }
    }
  };

  const handleServerFrames = (
    frames: ReturnType<JsonRpcLineFramer["feed"]>,
  ): void => {
    for (const frame of frames) {
      if (!frame.ok) continue;
      const info = extractJsonRpcInfo(frame.message);
      const idKey =
        info.id !== undefined && info.id !== null ? String(info.id) : undefined;
      if (idKey !== undefined && pending.has(idKey)) {
        const req = pending.get(idKey)!;
        pending.delete(idKey);
        recorder.record({
          transport: "stdio",
          protocolProfile,
          direction: "client->server",
          method: req.method,
          toolName: req.toolName,
          request: req.request,
          response: frame.message,
          latencyMs: Date.now() - req.startedAt,
        });
      } else {
        recorder.record({
          transport: "stdio",
          protocolProfile,
          direction: "server->client",
          method: info.method,
          toolName: info.toolName,
          response: frame.message,
          latencyMs: 0,
        });
      }
    }
  };

  const onInputData = (chunk: Buffer | string): void => {
    handleClientFrames(inFramer.feed(chunk));
    if (!child.stdin.destroyed && !child.stdin.writableEnded) {
      child.stdin.write(chunk);
    }
  };

  const onInputEnd = (): void => {
    handleClientFrames(inFramer.flush());
    if (!child.stdin.destroyed && !child.stdin.writableEnded) {
      child.stdin.end();
    }
  };

  child.stdin.on("error", () => {
    // Ignore EPIPE when child exits while caller is still writing to stdin
  });

  input.on("data", onInputData);
  input.on("end", onInputEnd);

  child.stdout.on("data", (chunk: Buffer) => {
    handleServerFrames(outFramer.feed(chunk));
    output.write(chunk);
  });

  child.stderr.on("data", (chunk: Buffer) => {
    errOut.write(chunk);
  });

  let exitCode: number;
  try {
    exitCode = await new Promise<number>((resolve, reject) => {
      child.once("error", reject);
      child.once("close", (code) => {
        handleServerFrames(outFramer.flush());
        resolve(code ?? 0);
      });
    });
  } finally {
    input.off("data", onInputData);
    input.off("end", onInputEnd);
  }

  for (const leftover of pending.values()) {
    recorder.record({
      transport: "stdio",
      protocolProfile,
      direction: "client->server",
      method: leftover.method,
      toolName: leftover.toolName,
      request: leftover.request,
      latencyMs: Date.now() - leftover.startedAt,
      meta: { unanswered: true },
    });
  }

  const cassette = recorder.flush();
  return { exitCode, cassette };
}

export interface StdioReplayOptions {
  cassette?: Cassette;
  cassettePath?: string;
  input?: Readable;
  output?: Writable;
}

export interface StdioReplayResult {
  requestsHandled: number;
  notificationsSeen: number;
}

function rewriteResponseId(
  response: unknown,
  id: string | number | null | undefined,
): unknown {
  if (id === undefined) return response;
  if (response && typeof response === "object" && !Array.isArray(response)) {
    const obj = response as Record<string, unknown>;
    if (obj.jsonrpc === "2.0") {
      return { ...obj, id };
    }
  }
  return response;
}

/**
 * Replays recorded JSON-RPC exchanges over newline-delimited stdio streams.
 */
export async function replayStdioStream(
  options: StdioReplayOptions,
): Promise<StdioReplayResult> {
  const cassette =
    options.cassette ??
    (options.cassettePath ? readCassetteFile(options.cassettePath) : undefined);
  if (!cassette) {
    throw new Error("replayStdioStream requires either `cassette` or `cassettePath`.");
  }

  const input = options.input ?? process.stdin;
  const output = options.output ?? process.stdout;

  const buckets = new Map<string, CassetteExchange[]>();
  const cursors = new Map<string, number>();

  for (const ex of cassette.exchanges) {
    if (ex.response === undefined) continue;
    if (
      ex.faultInjected &&
      ((ex.status && ex.status >= 400) ||
        ex.faultInjected === "sse-drop-mid-stream" ||
        ex.faultInjected === "sse-drop-after-tool-exec")
    ) {
      continue;
    }
    const key = `${ex.method ?? ""}::${ex.toolName ?? ""}`;
    const list = buckets.get(key) ?? [];
    list.push(ex);
    buckets.set(key, list);
  }

  const matchExchange = (
    method?: string,
    toolName?: string,
  ): CassetteExchange | undefined => {
    const exactKey = `${method ?? ""}::${toolName ?? ""}`;
    const exactList = buckets.get(exactKey);
    if (exactList && exactList.length > 0) {
      const idx = cursors.get(exactKey) ?? 0;
      cursors.set(exactKey, idx + 1);
      return exactList[Math.min(idx, exactList.length - 1)];
    }
    if (toolName) {
      const fallbackKey = `${method ?? ""}::`;
      const fallbackList = buckets.get(fallbackKey);
      if (fallbackList && fallbackList.length > 0) {
        const idx = cursors.get(fallbackKey) ?? 0;
        cursors.set(fallbackKey, idx + 1);
        return fallbackList[Math.min(idx, fallbackList.length - 1)];
      }
    }
    return undefined;
  };

  const framer = new JsonRpcLineFramer();
  let requestsHandled = 0;
  let notificationsSeen = 0;

  const handleFrames = (frames: ReturnType<JsonRpcLineFramer["feed"]>): void => {
    for (const frame of frames) {
      if (!frame.ok) {
        output.write(
          encodeJsonRpcLine({
            jsonrpc: "2.0",
            id: null,
            error: { code: -32700, message: `Parse error: ${frame.error}` },
          }),
        );
        continue;
      }
      const info = extractJsonRpcInfo(frame.message);
      if (info.isNotification) {
        notificationsSeen++;
        continue;
      }

      requestsHandled++;
      const matched = matchExchange(info.method, info.toolName);
      if (!matched) {
        output.write(
          encodeJsonRpcLine({
            jsonrpc: "2.0",
            id: info.id ?? null,
            error: {
              code: -32601,
              message: `No recorded stdio exchange for method "${info.method ?? "unknown"}"`,
            },
          }),
        );
        continue;
      }

      const response = rewriteResponseId(matched.response, info.id);
      output.write(encodeJsonRpcLine(response));
    }
  };

  await new Promise<void>((resolve, reject) => {
    input.on("data", (chunk: Buffer | string) => {
      handleFrames(framer.feed(chunk));
    });
    input.on("end", () => {
      handleFrames(framer.flush());
      resolve();
    });
    input.on("error", reject);
  });

  return { requestsHandled, notificationsSeen };
}
