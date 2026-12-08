import {
  createServer,
  type IncomingHttpHeaders,
  type IncomingMessage,
  type Server,
  type ServerResponse,
} from "node:http";
import type { AddressInfo } from "node:net";
import { readCassetteFile } from "./cassette.js";
import {
  ChaosEngine,
  buildOauthChallengeHeader,
  buildProtectedResourceMetadata,
} from "./chaos.js";
import {
  HEADER_MISMATCH_ERROR_CODE,
  extractJsonRpcInfo,
  validateMcpRoutingHeaders,
} from "./protocol.js";
import { formatSseFrame } from "./sse.js";
import type {
  Cassette,
  CassetteExchange,
  ChaosReport,
  FaultSpec,
  ProtocolProfile,
  SseFrame,
} from "./types.js";

export interface HttpReplayOptions {
  cassette?: Cassette;
  cassettePath?: string;
  host?: string;
  port?: number;
  protocolProfile?: ProtocolProfile;
  faults?: FaultSpec[];
  onSubscriptionCancel?: (subscriptionId: string) => void;
}

export interface RunningHttpReplay {
  url: string;
  port: number;
  server: Server;
  getChaosReport: () => ChaosReport;
  close: () => Promise<void>;
}

function flattenHeaders(headers: IncomingHttpHeaders): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers)) {
    if (v === undefined) continue;
    out[k] = Array.isArray(v) ? v.join(", ") : v;
  }
  return out;
}

function readBodyBuffer(req: IncomingMessage): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    if (req.errored) {
      reject(req.errored);
      return;
    }
    if (req.destroyed && !req.complete) {
      reject(new Error("Request aborted before body completed"));
      return;
    }
    const chunks: Buffer[] = [];
    let settled = false;
    req.on("data", (c: Buffer | string) => {
      chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c));
    });
    req.on("end", () => {
      if (settled) return;
      settled = true;
      resolve(Buffer.concat(chunks));
    });
    req.on("error", (err) => {
      if (settled) return;
      settled = true;
      reject(err);
    });
    req.on("close", () => {
      if (settled) return;
      if (!req.complete) {
        settled = true;
        reject(new Error("Request aborted before body completed"));
      }
    });
  });
}

function rewriteRpcId(payload: unknown, id: string | number | null | undefined): unknown {
  if (id === undefined) return payload;
  if (payload === null || typeof payload !== "object" || Array.isArray(payload)) {
    return payload;
  }
  const obj = payload as Record<string, unknown>;
  if (
    obj.jsonrpc === "2.0" &&
    (Object.prototype.hasOwnProperty.call(obj, "result") ||
      Object.prototype.hasOwnProperty.call(obj, "error"))
  ) {
    return { ...obj, id };
  }
  return payload;
}

function rewriteSseFrameIds(
  frames: SseFrame[],
  id: string | number | null | undefined,
): SseFrame[] {
  if (id === undefined) return frames.map((f) => ({ ...f }));
  return frames.map((frame) => {
    const trimmed = frame.data.trim();
    if (trimmed.startsWith("{") && trimmed.endsWith("}")) {
      try {
        const parsed = JSON.parse(frame.data);
        const rewritten = rewriteRpcId(parsed, id);
        if (rewritten !== parsed) {
          return { ...frame, data: JSON.stringify(rewritten) };
        }
      } catch {
        // leave unchanged
      }
    }
    return { ...frame };
  });
}

function sleepAbortable(ms: number, signal: AbortSignal): Promise<boolean> {
  if (ms <= 0) return Promise.resolve(true);
  if (signal.aborted) return Promise.resolve(false);
  return new Promise((resolve) => {
    const timer = setTimeout(() => {
      signal.removeEventListener("abort", onAbort);
      resolve(true);
    }, ms);
    const onAbort = (): void => {
      clearTimeout(timer);
      resolve(false);
    };
    signal.addEventListener("abort", onAbort, { once: true });
  });
}

function extractToolArgs(reqBody: unknown): unknown {
  if (reqBody && typeof reqBody === "object" && !Array.isArray(reqBody)) {
    const params = (reqBody as Record<string, unknown>).params;
    if (params && typeof params === "object" && !Array.isArray(params)) {
      return (params as Record<string, unknown>).arguments ?? {};
    }
  }
  return {};
}

function extractIdempotencyKey(
  headers: Record<string, string>,
  reqBody: unknown,
): string | undefined {
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === "idempotency-key" && v.trim()) {
      return v.trim();
    }
  }
  if (reqBody && typeof reqBody === "object" && !Array.isArray(reqBody)) {
    const params = (reqBody as Record<string, unknown>).params;
    if (params && typeof params === "object" && !Array.isArray(params)) {
      const meta = (params as Record<string, unknown>)._meta;
      if (meta && typeof meta === "object" && !Array.isArray(meta)) {
        const key = (meta as Record<string, unknown>).idempotencyKey;
        if (typeof key === "string" && key.trim()) {
          return key.trim();
        }
      }
    }
  }
  return undefined;
}

class ExchangeMatcher {
  private readonly buckets = new Map<string, CassetteExchange[]>();
  private readonly cursors = new Map<string, number>();
  private readonly getStreams: CassetteExchange[] = [];

  constructor(exchanges: CassetteExchange[]) {
    for (const ex of exchanges) {
      // Skip fault-injected error or dropped-stream exchanges when building clean replay matches
      if (
        ex.faultInjected &&
        ((ex.status && ex.status >= 400) ||
          ex.faultInjected === "sse-drop-mid-stream" ||
          ex.faultInjected === "sse-drop-after-tool-exec")
      ) {
        continue;
      }
      if (ex.httpMethod === "GET") {
        this.getStreams.push(ex);
        continue;
      }
      const key = this.makeKey(ex.method, ex.toolName);
      const list = this.buckets.get(key) ?? [];
      list.push(ex);
      this.buckets.set(key, list);
    }
  }

  private makeKey(method?: string, toolName?: string): string {
    return `${method ?? ""}::${toolName ?? ""}`;
  }

  match(method?: string, toolName?: string): CassetteExchange | undefined {
    const exactKey = this.makeKey(method, toolName);
    const exact = this.nextFromBucket(exactKey);
    if (exact) return exact;
    if (toolName) {
      return this.nextFromBucket(this.makeKey(method, undefined));
    }
    return undefined;
  }

  matchGetStream(): CassetteExchange | undefined {
    return this.getStreams[0];
  }

  private nextFromBucket(key: string): CassetteExchange | undefined {
    const list = this.buckets.get(key);
    if (!list || list.length === 0) {
      return undefined;
    }
    const idx = this.cursors.get(key) ?? 0;
    const item = list[Math.min(idx, list.length - 1)]!;
    this.cursors.set(key, idx + 1);
    return item;
  }
}

export async function startHttpReplayServer(
  options: HttpReplayOptions,
): Promise<RunningHttpReplay> {
  const cassette =
    options.cassette ??
    (options.cassettePath ? readCassetteFile(options.cassettePath) : undefined);
  if (!cassette) {
    throw new Error("startHttpReplayServer requires either `cassette` or `cassettePath`.");
  }

  const protocolProfile: ProtocolProfile =
    options.protocolProfile ?? cassette.header.protocolProfile;
  const host = options.host ?? "127.0.0.1";
  const port = options.port ?? 0;

  const matcher = new ExchangeMatcher(cassette.exchanges);
  const chaos = new ChaosEngine(options.faults ?? []);
  const activeSessions = new Set<string>();
  let sessionCounter = 0;
  let eventCounter = 0;
  let subscriptionCounter = 0;
  let boundPort = port;

  const handleRequest = async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    const reqUrl = req.url ?? "/";
    const httpMethod = req.method ?? "GET";
    const reqHeaders = flattenHeaders(req.headers);

    if (httpMethod === "GET" && reqUrl === "/.well-known/oauth-protected-resource") {
      if (!res.headersSent && !res.destroyed) {
        const origin = `http://${host}:${boundPort}`;
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify(buildProtectedResourceMetadata(origin)));
      }
      return;
    }

    if (httpMethod === "GET" && reqUrl === "/__replay__/status") {
      if (!res.headersSent && !res.destroyed) {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify(chaos.getReport(), null, 2));
      }
      return;
    }

    // SEP-2567: Reject Mcp-Session-Id under 2026-07-28 profile
    if (protocolProfile === "2026-07-28" && reqHeaders["mcp-session-id"] !== undefined) {
      res.writeHead(400, { "content-type": "application/json" });
      res.end(
        JSON.stringify({
          jsonrpc: "2.0",
          id: null,
          error: {
            code: -32600,
            message: "Mcp-Session-Id is disallowed under 2026-07-28 (SEP-2567)",
          },
        }),
      );
      return;
    }

    // DELETE session teardown (2025-11-25)
    if (httpMethod === "DELETE") {
      const sid = reqHeaders["mcp-session-id"];
      if (sid) {
        activeSessions.delete(sid);
      }
      res.writeHead(204);
      res.end();
      return;
    }

    // Standalone GET SSE stream + Last-Event-ID resume
    if (httpMethod === "GET") {
      const oauthCheck = chaos.checkOauth401(reqHeaders["authorization"], "sse/get");
      if (oauthCheck.inject401) {
        const origin = `http://${host}:${boundPort}`;
        res.writeHead(401, {
          "content-type": "application/json",
          "www-authenticate": buildOauthChallengeHeader(origin),
        });
        res.end(JSON.stringify({ error: "unauthorized" }));
        return;
      }

      const session404 = chaos.checkSession404(reqHeaders["mcp-session-id"], "sse/get");
      if (session404.inject404) {
        res.writeHead(404, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            error: "session_not_found",
            reason: session404.reason,
          }),
        );
        return;
      }

      const lastEventId = reqHeaders["last-event-id"];
      if (lastEventId) {
        const cached = chaos.getCachedResultByEventId(lastEventId);
        if (cached) {
          res.writeHead(200, {
            "content-type": "text/event-stream",
            "cache-control": "no-cache",
            connection: "keep-alive",
          });
          for (const frame of cached.frames) {
            res.write(formatSseFrame(frame));
          }
          res.end();
          return;
        }
      }

      const getEx = matcher.matchGetStream();
      const allFrames = getEx?.sseFrames ?? [];
      let framesToSend = allFrames;
      if (lastEventId) {
        const foundIdx = allFrames.findIndex((f) => f.id === lastEventId);
        if (foundIdx >= 0) {
          framesToSend = allFrames.slice(foundIdx + 1);
        }
      }

      res.writeHead(200, {
        "content-type": "text/event-stream",
        "cache-control": "no-cache",
        connection: "keep-alive",
      });
      for (const frame of framesToSend) {
        res.write(formatSseFrame(frame));
      }
      res.end();
      return;
    }

    // POST JSON-RPC exchange
    let bodyBuf: Buffer;
    try {
      bodyBuf = await readBodyBuffer(req);
    } catch {
      if (!res.headersSent && !res.destroyed) {
        res.writeHead(400, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            jsonrpc: "2.0",
            id: null,
            error: { code: -32700, message: "Request body aborted or unreadable" },
          }),
        );
      } else if (!res.writableEnded && !res.destroyed) {
        res.end();
      }
      return;
    }
    const bodyText = bodyBuf.toString("utf8");
    let parsedReq: unknown;
    try {
      parsedReq = bodyText.trim() ? JSON.parse(bodyText) : undefined;
    } catch {
      if (!res.headersSent && !res.destroyed) {
        res.writeHead(400, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            jsonrpc: "2.0",
            id: null,
            error: { code: -32700, message: "Parse error" },
          }),
        );
      }
      return;
    }

    const rpcInfo = extractJsonRpcInfo(parsedReq);

    // Fault: oauth-401 (enforce auth before serving cached results or replaying)
    const oauthCheck = chaos.checkOauth401(reqHeaders["authorization"], rpcInfo.method);
    if (oauthCheck.inject401) {
      const origin = `http://${host}:${boundPort}`;
      res.writeHead(401, {
        "content-type": "application/json",
        "www-authenticate": buildOauthChallengeHeader(origin),
      });
      res.end(JSON.stringify({ error: "unauthorized", error_description: "Bearer token required" }));
      return;
    }

    // Check Last-Event-ID cached resume on POST as well
    const lastEventId = reqHeaders["last-event-id"];
    if (lastEventId) {
      const cached = chaos.getCachedResultByEventId(lastEventId);
      if (cached) {
        res.writeHead(200, {
          "content-type": "text/event-stream",
          "cache-control": "no-cache",
          connection: "keep-alive",
        });
        for (const frame of rewriteSseFrameIds(cached.frames, rpcInfo.id)) {
          res.write(formatSseFrame(frame));
        }
        res.end();
        return;
      }
    }

    // Fault: session-404 (2025-11-25)
    if (protocolProfile === "2025-11-25") {
      const session404 = chaos.checkSession404(reqHeaders["mcp-session-id"], rpcInfo.method);
      if (session404.inject404) {
        if (reqHeaders["mcp-session-id"]) {
          activeSessions.delete(reqHeaders["mcp-session-id"]);
        }
        res.writeHead(404, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            jsonrpc: "2.0",
            id: rpcInfo.id ?? null,
            error: {
              code: -32001,
              message: "Session not found or expired; re-initialize required",
              data: { reason: session404.reason },
            },
          }),
        );
        return;
      }
    }

    // SEP-2243 validation (2026-07-28) + ows-header fault
    if (protocolProfile === "2026-07-28") {
      const headerValidation = validateMcpRoutingHeaders(reqHeaders, parsedReq);
      if (!headerValidation.valid && headerValidation.error) {
        chaos.recordOwsHeaderViolation(
          `Rejected SEP-2243 header violation (${headerValidation.error.message})`,
          rpcInfo.method,
        );
        res.writeHead(400, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            jsonrpc: "2.0",
            id: rpcInfo.id ?? null,
            error: headerValidation.error,
          }),
        );
        return;
      }
    }

    if (chaos.shouldInjectOwsHeader(rpcInfo.method)) {
      res.writeHead(400, { "content-type": "application/json" });
      res.end(
        JSON.stringify({
          jsonrpc: "2.0",
          id: rpcInfo.id ?? null,
          error: {
            code: HEADER_MISMATCH_ERROR_CODE,
            message: "HeaderMismatch",
            data: {
              header: rpcInfo.toolName ? "Mcp-Name" : "x-mcp-header",
              reason: "ows-whitespace-violation",
              injectedFault: "ows-header",
            },
          },
        }),
      );
      return;
    }

    // SEP-2575: `subscriptions/listen` POST stream + deterministic stream-close cancellation
    if (protocolProfile === "2026-07-28" && rpcInfo.method === "subscriptions/listen") {
      subscriptionCounter++;
      const subId = `sub-${subscriptionCounter}`;
      const matched = matcher.match("subscriptions/listen");
      const frames: SseFrame[] =
        matched?.sseFrames && matched.sseFrames.length > 0
          ? matched.sseFrames
          : [
              {
                id: `${subId}-1`,
                event: "message",
                data: JSON.stringify({
                  jsonrpc: "2.0",
                  method: "notifications/resources/updated",
                  params: { subscriptionId: subId, uri: "mcp://resource/live" },
                }),
              },
            ];

      res.writeHead(200, {
        "content-type": "text/event-stream",
        "cache-control": "no-cache",
        connection: "keep-alive",
      });
      for (const frame of frames) {
        res.write(formatSseFrame(frame));
      }

      // Keep subscription stream open until client closes/aborts to prove stream-close cancel!
      const heartbeat = setInterval(() => {
        if (!res.writableEnded && !res.destroyed) {
          res.write(": keepalive\n\n");
        }
      }, 5000);
      heartbeat.unref();

      let cancelled = false;
      const onClose = (): void => {
        if (cancelled) return;
        cancelled = true;
        clearInterval(heartbeat);
        chaos.recordSubscriptionCancelled();
        options.onSubscriptionCancel?.(subId);
      };
      res.on("close", onClose);
      return;
    }

    // 2025-11-25 notification acknowledgement
    if (rpcInfo.isNotification) {
      const matchedNotif = matcher.match(rpcInfo.method);
      const status = matchedNotif?.status ?? 202;
      res.writeHead(status);
      res.end();
      return;
    }

    // Look up recorded exchange
    const matched = matcher.match(rpcInfo.method, rpcInfo.toolName);
    if (!matched) {
      res.writeHead(404, { "content-type": "application/json" });
      res.end(
        JSON.stringify({
          jsonrpc: "2.0",
          id: rpcInfo.id ?? null,
          error: {
            code: -32601,
            message: `No recorded exchange found for method "${rpcInfo.method ?? "unknown"}"${rpcInfo.toolName ? ` (tool "${rpcInfo.toolName}")` : ""}`,
          },
        }),
      );
      return;
    }

    // Track `tools/call` executions for idempotency checking
    let toolExecKey: string | undefined;
    if (rpcInfo.method === "tools/call" && rpcInfo.toolName) {
      const idempotencyKey = extractIdempotencyKey(reqHeaders, parsedReq);
      const args = extractToolArgs(parsedReq);
      const exec = chaos.recordToolExecution({
        toolName: rpcInfo.toolName,
        args,
        requestId: rpcInfo.id ?? null,
        idempotencyKey,
      });
      toolExecKey = exec.record.key;
    }

    const resHeaders: Record<string, string> = {};
    if (protocolProfile === "2025-11-25" && rpcInfo.method === "initialize") {
      sessionCounter++;
      const sid = `replay-session-${sessionCounter}`;
      activeSessions.add(sid);
      resHeaders["mcp-session-id"] = sid;
    }

    const useSse = Boolean(matched.sseFrames && matched.sseFrames.length > 0);
    const rewrittenResponse = rewriteRpcId(matched.response, rpcInfo.id);
    const rewrittenFrames = useSse
      ? rewriteSseFrameIds(matched.sseFrames!, rpcInfo.id)
      : [
          {
            id: `evt-res-${++eventCounter}`,
            event: "message",
            data: JSON.stringify(rewrittenResponse),
          },
        ];

    // Fault: sse-drop-after-tool-exec
    if (
      rpcInfo.method === "tools/call" &&
      rpcInfo.toolName &&
      toolExecKey &&
      chaos.shouldDropAfterToolExec(rpcInfo.toolName, toolExecKey)
    ) {
      const eventId = `evt-exec-${++eventCounter}`;
      chaos.cacheCompletedToolResult({
        eventId,
        toolName: rpcInfo.toolName,
        key: toolExecKey,
        frames: rewrittenFrames,
        response: rewrittenResponse,
      });
      res.writeHead(200, {
        ...resHeaders,
        "content-type": "text/event-stream",
        "cache-control": "no-cache",
        connection: "keep-alive",
      });
      res.flushHeaders();
      res.write(
        formatSseFrame({
          id: eventId,
          event: "message",
          data: JSON.stringify({
            jsonrpc: "2.0",
            method: "notifications/progress",
            params: { progressToken: eventId, progress: 1, total: 1 },
          }),
        }),
        () => {
          setTimeout(() => {
            res.socket?.destroy();
          }, 5);
        },
      );
      return;
    }

    // Fault: sse-drop-mid-stream
    if (
      (useSse || (reqHeaders["accept"] ?? "").includes("text/event-stream")) &&
      rpcInfo.method !== "initialize" &&
      chaos.shouldDropMidStream(rpcInfo.method)
    ) {
      res.writeHead(200, {
        ...resHeaders,
        "content-type": "text/event-stream",
        "cache-control": "no-cache",
        connection: "keep-alive",
      });
      res.flushHeaders();
      res.write(
        formatSseFrame({
          id: "partial-1",
          event: "message",
          data: JSON.stringify({
            jsonrpc: "2.0",
            method: "notifications/progress",
            params: { progressToken: "mid-stream", progress: 1, total: 2 },
          }),
        }),
        () => {
          setTimeout(() => {
            res.socket?.destroy();
          }, 5);
        },
      );
      return;
    }

    const slowDelayMs =
      rpcInfo.method !== "initialize" ? chaos.getSlowChunkDelayMs(rpcInfo.method) : 0;

    const abortController = new AbortController();
    const onClose = (): void => abortController.abort();
    res.on("close", onClose);

    if (useSse) {
      res.writeHead(matched.status ?? 200, {
        ...resHeaders,
        "content-type": "text/event-stream",
        "cache-control": "no-cache",
        connection: "keep-alive",
      });
      for (const frame of rewrittenFrames) {
        if (slowDelayMs > 0) {
          const ok = await sleepAbortable(slowDelayMs, abortController.signal);
          if (!ok || res.writableEnded || res.destroyed) break;
        }
        res.write(formatSseFrame(frame));
      }
      if (!res.writableEnded && !res.destroyed) {
        res.end();
      }
    } else {
      const payload = JSON.stringify(rewrittenResponse ?? {});
      res.writeHead(matched.status ?? 200, {
        ...resHeaders,
        "content-type": "application/json",
      });
      if (slowDelayMs > 0) {
        const step = Math.max(1, Math.ceil(payload.length / 3));
        for (let i = 0; i < payload.length; i += step) {
          const ok = await sleepAbortable(slowDelayMs, abortController.signal);
          if (!ok || res.writableEnded || res.destroyed) break;
          res.write(payload.slice(i, i + step));
        }
        if (!res.writableEnded && !res.destroyed) {
          res.end();
        }
      } else {
        res.end(payload);
      }
    }

    res.off("close", onClose);
  };

  const server = createServer((req, res) => {
    handleRequest(req, res).catch((err) => {
      if (!res.headersSent && !res.destroyed) {
        res.writeHead(500, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            jsonrpc: "2.0",
            id: null,
            error: {
              code: -32603,
              message: `Replay server error: ${err instanceof Error ? err.message : String(err)}`,
            },
          }),
        );
      } else if (!res.writableEnded && !res.destroyed) {
        res.end();
      }
    });
  });

  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, host, () => {
      server.off("error", reject);
      resolve();
    });
  });

  const addr = server.address() as AddressInfo;
  boundPort = addr.port;
  const url = `http://${host}:${addr.port}`;

  return {
    url,
    port: addr.port,
    server,
    getChaosReport: () => chaos.getReport(),
    close: async () => {
      server.closeAllConnections();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}
