import {
  createServer,
  request as httpRequest,
  type IncomingHttpHeaders,
  type IncomingMessage,
  type Server,
  type ServerResponse,
} from "node:http";
import { request as httpsRequest } from "node:https";
import type { AddressInfo } from "node:net";
import type { Transform } from "node:stream";
import { StringDecoder } from "node:string_decoder";
import {
  brotliDecompressSync,
  createBrotliDecompress,
  createGunzip,
  createInflate,
  gunzipSync,
  inflateSync,
} from "node:zlib";
import { CassetteRecorder } from "./cassette.js";
import {
  ChaosEngine,
  buildOauthChallengeHeader,
  buildProtectedResourceMetadata,
} from "./chaos.js";
import {
  HEADER_MISMATCH_ERROR_CODE,
  encodeMcpHeaderValue,
  extractJsonRpcInfo,
} from "./protocol.js";
import { SseParser, formatSseFrame } from "./sse.js";
import {
  DEFAULT_PROTOCOL_PROFILE,
  type Cassette,
  type ChaosReport,
  type FaultSpec,
  type ProtocolProfile,
  type RedactionOptions,
  type SseFrame,
  type TokenCounter,
} from "./types.js";

export interface HttpProxyOptions {
  targetUrl: string;
  outFile: string;
  host?: string;
  port?: number;
  protocolProfile?: ProtocolProfile;
  faults?: FaultSpec[];
  redaction?: RedactionOptions;
  tokenCounter?: TokenCounter;
}

export interface RunningHttpProxy {
  url: string;
  port: number;
  server: Server;
  getChaosReport: () => ChaosReport;
  getCassette: () => Cassette;
  close: () => Promise<Cassette>;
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
    req.on("data", (chunk: Buffer | string) => {
      chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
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

function tryParseJson(raw: string): unknown {
  const trimmed = raw.trim();
  if (!trimmed) return undefined;
  try {
    return JSON.parse(trimmed);
  } catch {
    return raw;
  }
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

function extractToolArgs(reqBody: unknown): unknown {
  if (reqBody && typeof reqBody === "object" && !Array.isArray(reqBody)) {
    const params = (reqBody as Record<string, unknown>).params;
    if (params && typeof params === "object" && !Array.isArray(params)) {
      return (params as Record<string, unknown>).arguments ?? {};
    }
  }
  return {};
}

const HOP_BY_HOP_HEADERS = new Set([
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "proxy-connection",
  "te",
  "trailer",
  "trailers",
  "transfer-encoding",
  "upgrade",
]);

const MAX_DECOMPRESSED_BYTES = 32 * 1024 * 1024;
const SUPPORTED_CONTENT_ENCODINGS = new Set(["gzip", "x-gzip", "deflate", "br"]);

function parseContentEncodings(headerValue: string | undefined): string[] {
  if (!headerValue) return [];
  return headerValue
    .split(",")
    .map((part) => part.trim().toLowerCase())
    .filter((part) => part.length > 0 && part !== "identity");
}

function decompressBufferedBody(
  rawBody: Buffer,
  contentEncoding: string | undefined,
): { body: Buffer; decompressed: boolean } {
  const encodings = parseContentEncodings(contentEncoding);
  if (encodings.length === 0 || rawBody.length === 0) {
    return { body: rawBody, decompressed: false };
  }
  if (!encodings.every((enc) => SUPPORTED_CONTENT_ENCODINGS.has(enc))) {
    return { body: rawBody, decompressed: false };
  }
  let current = rawBody;
  for (let i = encodings.length - 1; i >= 0; i--) {
    const enc = encodings[i]!;
    if (enc === "gzip" || enc === "x-gzip") {
      current = gunzipSync(current, { maxOutputLength: MAX_DECOMPRESSED_BYTES });
    } else if (enc === "deflate") {
      current = inflateSync(current, { maxOutputLength: MAX_DECOMPRESSED_BYTES });
    } else if (enc === "br") {
      current = brotliDecompressSync(current, { maxOutputLength: MAX_DECOMPRESSED_BYTES });
    }
  }
  return { body: current, decompressed: true };
}

function createDecompressStreamChain(contentEncoding: string | undefined): Transform[] {
  const encodings = parseContentEncodings(contentEncoding);
  if (encodings.length === 0 || !encodings.every((enc) => SUPPORTED_CONTENT_ENCODINGS.has(enc))) {
    return [];
  }
  const streams: Transform[] = [];
  for (let i = encodings.length - 1; i >= 0; i--) {
    const enc = encodings[i]!;
    if (enc === "gzip" || enc === "x-gzip") {
      streams.push(createGunzip());
    } else if (enc === "deflate") {
      streams.push(createInflate());
    } else if (enc === "br") {
      streams.push(createBrotliDecompress());
    }
  }
  return streams;
}

function isBodylessResponse(httpMethod: string, status: number): boolean {
  return (
    httpMethod.toUpperCase() === "HEAD" ||
    status === 204 ||
    status === 304 ||
    (status >= 100 && status < 200)
  );
}

function getConnectionHeaderTokens(headers: Record<string, string>): Set<string> {
  const tokens = new Set<string>();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === "connection") {
      for (const token of v.split(",")) {
        const normalized = token.trim().toLowerCase();
        if (normalized) {
          tokens.add(normalized);
        }
      }
    }
  }
  return tokens;
}

function buildUpstreamRequestHeaders(
  headers: Record<string, string>,
  bodyLength: number,
): Record<string, string> {
  const connectionTokens = getConnectionHeaderTokens(headers);
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers)) {
    const lower = k.toLowerCase();
    if (
      lower === "host" ||
      lower === "content-length" ||
      lower === "accept-encoding" ||
      HOP_BY_HOP_HEADERS.has(lower) ||
      connectionTokens.has(lower)
    ) {
      continue;
    }
    out[k] = v;
  }
  out["accept-encoding"] = "identity";
  if (bodyLength > 0) {
    out["content-length"] = String(bodyLength);
  }
  return out;
}

function stripHopByHopResponseHeaders(
  headers: Record<string, string>,
): Record<string, string> {
  const connectionTokens = getConnectionHeaderTokens(headers);
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers)) {
    const lower = k.toLowerCase();
    if (
      lower === "content-length" ||
      HOP_BY_HOP_HEADERS.has(lower) ||
      connectionTokens.has(lower)
    ) {
      continue;
    }
    out[k] = v;
  }
  return out;
}

interface UpstreamResponseData {
  status: number;
  headers: Record<string, string>;
  bodyText: string;
  sseFrames?: SseFrame[];
}

function forwardToUpstreamBuffered(
  target: URL,
  method: string,
  reqPath: string,
  headers: Record<string, string>,
  body: Buffer,
): Promise<UpstreamResponseData> {
  return new Promise((resolve, reject) => {
    const isHttps = target.protocol === "https:";
    const requester = isHttps ? httpsRequest : httpRequest;
    const outHeaders = buildUpstreamRequestHeaders(headers, body.length);

    let settled = false;
    const fail = (err: unknown): void => {
      if (settled) return;
      settled = true;
      reject(err);
    };

    const finalPath = resolveTargetPath(target, reqPath);
    const upReq = requester(
      {
        hostname: target.hostname,
        port: target.port || (isHttps ? 443 : 80),
        path: finalPath,
        method,
        headers: outHeaders,
      },
      (upRes) => {
        const chunks: Buffer[] = [];
        upRes.on("data", (c: Buffer) => chunks.push(c));
        upRes.on("end", () => {
          if (settled) return;
          settled = true;
          try {
            const resHeaders = flattenHeaders(upRes.headers);
            const rawBody = Buffer.concat(chunks);
            const { body, decompressed } = decompressBufferedBody(
              rawBody,
              resHeaders["content-encoding"],
            );
            if (decompressed) {
              delete resHeaders["content-encoding"];
            }
            const bodyText = body.toString("utf8");
            const contentType = (resHeaders["content-type"] ?? "").toLowerCase();
            let sseFrames: SseFrame[] | undefined;
            if (contentType.includes("text/event-stream")) {
              const parser = new SseParser();
              sseFrames = [...parser.feed(bodyText), ...parser.flush()];
            }
            resolve({
              status: upRes.statusCode ?? 200,
              headers: resHeaders,
              bodyText,
              sseFrames,
            });
          } catch (err) {
            reject(err);
          }
        });
        upRes.on("error", fail);
        upRes.on("close", () => {
          if (!settled && !upRes.complete) {
            fail(new Error("Upstream response closed before completion"));
          }
        });
      },
    );

    upReq.on("error", fail);
    if (body.length > 0) {
      upReq.write(body);
    }
    upReq.end();
  });
}

function resolveTargetPath(target: URL, incomingPath: string): string {
  const qIdx = incomingPath.indexOf("?");
  const inPathOnly = qIdx >= 0 ? incomingPath.slice(0, qIdx) : incomingPath;
  const inQuery = qIdx >= 0 ? incomingPath.slice(qIdx + 1) : "";
  const basePath = target.pathname;

  let resolvedPath: string;
  if (!basePath || basePath === "/") {
    resolvedPath = inPathOnly || "/";
  } else if (inPathOnly === "/" || inPathOnly === "") {
    resolvedPath = basePath;
  } else if (inPathOnly.startsWith(basePath)) {
    resolvedPath = inPathOnly;
  } else {
    const cleanBase = basePath.endsWith("/") ? basePath.slice(0, -1) : basePath;
    resolvedPath = `${cleanBase}${inPathOnly.startsWith("/") ? "" : "/"}${inPathOnly}`;
  }

  const targetQuery = target.search.startsWith("?") ? target.search.slice(1) : target.search;
  if (targetQuery && inQuery) {
    return `${resolvedPath}?${targetQuery}&${inQuery}`;
  }
  if (targetQuery) {
    return `${resolvedPath}?${targetQuery}`;
  }
  if (inQuery) {
    return `${resolvedPath}?${inQuery}`;
  }
  return resolvedPath;
}

export async function startHttpRecorderProxy(
  options: HttpProxyOptions,
): Promise<RunningHttpProxy> {
  const target = new URL(options.targetUrl);
  const protocolProfile = options.protocolProfile ?? DEFAULT_PROTOCOL_PROFILE;
  const host = options.host ?? "127.0.0.1";
  const port = options.port ?? 0;

  const recorder = new CassetteRecorder({
    filePath: options.outFile,
    protocolProfile,
    transport: "streamable-http",
    redaction: options.redaction,
    tokenCounter: options.tokenCounter,
  });
  const chaos = new ChaosEngine(options.faults ?? []);
  const activeLiveStreams = new Set<Promise<void>>();
  let eventCounter = 0;
  let boundPort = port;

  const server = createServer(async (req, res) => {
    const startedAt = Date.now();
    const reqUrl = req.url ?? "/";
    const httpMethod = req.method ?? "GET";
    const reqHeaders = flattenHeaders(req.headers);

    // Local RFC 9728 Protected Resource Metadata endpoint for offline oauth-401 flows
    if (httpMethod === "GET" && reqUrl === "/.well-known/oauth-protected-resource") {
      if (!res.headersSent && !res.destroyed) {
        const origin = `http://${host}:${boundPort}`;
        const body = JSON.stringify(buildProtectedResourceMetadata(origin));
        res.writeHead(200, { "content-type": "application/json" });
        res.end(body);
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

    try {
      const bodyText = bodyBuf.toString("utf8");
      const parsedReq = tryParseJson(bodyText);
      const rpcInfo = extractJsonRpcInfo(parsedReq);

      // Fault: oauth-401 (check auth before serving cached results or forwarding)
      const oauthCheck = chaos.checkOauth401(reqHeaders["authorization"], rpcInfo.method);
      if (oauthCheck.inject401) {
        const origin = `http://${host}:${boundPort}`;
        const challenge = buildOauthChallengeHeader(origin);
        const errBody = {
          error: "unauthorized",
          error_description: "Bearer token required",
        };
        const resHeaders = {
          "content-type": "application/json",
          "www-authenticate": challenge,
        };
        res.writeHead(401, resHeaders);
        res.end(JSON.stringify(errBody));
        recorder.record({
          transport: "streamable-http",
          protocolProfile,
          direction: "client->server",
          httpMethod,
          path: reqUrl,
          method: rpcInfo.method,
          toolName: rpcInfo.toolName,
          request: parsedReq,
          headers: reqHeaders,
          responseHeaders: resHeaders,
          status: 401,
          response: errBody,
          latencyMs: Date.now() - startedAt,
          faultInjected: "oauth-401",
        });
        return;
      }

      // Safe Last-Event-ID resume from post-tool-exec cache (prevents duplicate execution!)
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
          recorder.record({
            transport: "streamable-http",
            protocolProfile,
            direction: "client->server",
            httpMethod,
            path: reqUrl,
            method: rpcInfo.method ?? "sse/resume",
            toolName: cached.toolName,
            request: parsedReq,
            headers: reqHeaders,
            responseHeaders: { "content-type": "text/event-stream" },
            status: 200,
            response: cached.response,
            sseFrames: cached.frames,
            latencyMs: Date.now() - startedAt,
            faultInjected: null,
            meta: { resumedFromEventId: lastEventId },
          });
          return;
        }
      }

      // Fault: session-404
      const session404 = chaos.checkSession404(reqHeaders["mcp-session-id"], rpcInfo.method);
      if (session404.inject404) {
        const errBody = {
          jsonrpc: "2.0",
          id: rpcInfo.id ?? null,
          error: {
            code: -32001,
            message: "Session not found or expired; re-initialize required",
            data: { reason: session404.reason },
          },
        };
        const resHeaders = { "content-type": "application/json" };
        res.writeHead(404, resHeaders);
        res.end(JSON.stringify(errBody));
        recorder.record({
          transport: "streamable-http",
          protocolProfile,
          direction: "client->server",
          httpMethod,
          path: reqUrl,
          method: rpcInfo.method,
          toolName: rpcInfo.toolName,
          request: parsedReq,
          headers: reqHeaders,
          responseHeaders: resHeaders,
          status: 404,
          response: errBody,
          latencyMs: Date.now() - startedAt,
          faultInjected: "session-404",
        });
        return;
      }

      // Fault: ows-header (mutates routing header before forwarding under 2026-07-28)
      const forwardHeaders: Record<string, string> = { ...reqHeaders };
      let injectedFault: string | null = null;
      if (chaos.shouldInjectOwsHeader(rpcInfo.method)) {
        injectedFault = "ows-header";
        if (rpcInfo.toolName) {
          forwardHeaders["mcp-name"] = encodeMcpHeaderValue(` ${rpcInfo.toolName} `);
        }
        forwardHeaders["x-mcp-header"] = "invalid ows header";
      }

      // Live streaming path for 2026-07-28 `subscriptions/listen` and 2025-11-25 standalone GET SSE streams
      const isLiveGetSse =
        httpMethod === "GET" &&
        (reqHeaders["accept"] ?? "").toLowerCase().includes("text/event-stream");
      if (rpcInfo.method === "subscriptions/listen" || isLiveGetSse) {
        const livePromise = proxyLiveSseStream({
          target,
          httpMethod,
          reqUrl,
          forwardHeaders,
          bodyBuf,
          parsedReq,
          rpcInfo,
          protocolProfile,
          startedAt,
          res,
          recorder,
          chaos,
          injectedFault,
          isSubscriptionStream: rpcInfo.method === "subscriptions/listen",
        });
        activeLiveStreams.add(livePromise);
        try {
          await livePromise;
        } finally {
          activeLiveStreams.delete(livePromise);
        }
        return;
      }

      // Track tool execution for `tools/call`
      let toolExecKey: string | undefined;
      let toolExecCount: number | undefined;
      let toolDroppedAfterExec = 0;
      let toolIdempotencyKey: string | undefined;
      let toolIsDuplicate = false;
      if (rpcInfo.method === "tools/call" && rpcInfo.toolName) {
        toolIdempotencyKey = extractIdempotencyKey(reqHeaders, parsedReq);
        const args = extractToolArgs(parsedReq);
        const exec = chaos.recordToolExecution({
          toolName: rpcInfo.toolName,
          args,
          requestId: rpcInfo.id ?? null,
          idempotencyKey: toolIdempotencyKey,
        });
        toolExecKey = exec.record.key;
        toolExecCount = exec.record.executions;
        toolDroppedAfterExec = exec.record.droppedAfterExec;
        toolIsDuplicate = exec.isDuplicate;
      }

      // Forward to upstream server (executes tool BEFORE any post-exec drop!)
      const upstream = await forwardToUpstreamBuffered(
        target,
        httpMethod,
        reqUrl,
        forwardHeaders,
        bodyBuf,
      );

      const parsedRes = upstream.sseFrames
        ? extractFinalRpcFromSse(upstream.sseFrames)
        : tryParseJson(upstream.bodyText);

      // Fault: sse-drop-after-tool-exec
      if (
        rpcInfo.method === "tools/call" &&
        rpcInfo.toolName &&
        toolExecKey &&
        chaos.shouldDropAfterToolExec(rpcInfo.toolName, toolExecKey)
      ) {
        eventCounter++;
        const eventId = `evt-exec-${eventCounter}`;
        const finalFrames: SseFrame[] =
          upstream.sseFrames && upstream.sseFrames.length > 0
            ? upstream.sseFrames
            : [
                {
                  id: `${eventId}-result`,
                  event: "message",
                  data: upstream.bodyText,
                },
              ];
        chaos.cacheCompletedToolResult({
          eventId,
          toolName: rpcInfo.toolName,
          key: toolExecKey,
          frames: finalFrames,
          response: parsedRes,
        });

        // Write partial progress SSE frame with eventId then abruptly kill socket!
        res.writeHead(200, {
          "content-type": "text/event-stream",
          "cache-control": "no-cache",
          connection: "keep-alive",
        });
        const progressFrame: SseFrame = {
          id: eventId,
          event: "message",
          data: JSON.stringify({
            jsonrpc: "2.0",
            method: "notifications/progress",
            params: {
              progressToken: eventId,
              progress: 1,
              total: 1,
            },
          }),
        };
        res.flushHeaders();
        res.write(formatSseFrame(progressFrame), () => {
          setTimeout(() => {
            res.socket?.destroy();
          }, 5);
        });

        recorder.record({
          transport: "streamable-http",
          protocolProfile,
          direction: "client->server",
          httpMethod,
          path: reqUrl,
          method: rpcInfo.method,
          toolName: rpcInfo.toolName,
          request: parsedReq,
          headers: reqHeaders,
          responseHeaders: { "content-type": "text/event-stream" },
          status: 200,
          response: parsedRes,
          sseFrames: [progressFrame],
          latencyMs: Date.now() - startedAt,
          faultInjected: "sse-drop-after-tool-exec",
          meta: {
            toolExecutions: toolExecCount,
            droppedAfterExec: toolDroppedAfterExec + 1,
            resumeEventId: eventId,
            droppedBeforeResultDelivered: true,
          },
        });
        return;
      }

      // Fault: sse-drop-mid-stream
      if (
        (upstream.sseFrames || (reqHeaders["accept"] ?? "").includes("text/event-stream")) &&
        rpcInfo.method !== "initialize" &&
        rpcInfo.method !== "notifications/initialized" &&
        chaos.shouldDropMidStream(rpcInfo.method)
      ) {
        res.writeHead(200, {
          "content-type": "text/event-stream",
          "cache-control": "no-cache",
          connection: "keep-alive",
        });
        const partialFrame: SseFrame = upstream.sseFrames?.[0] ?? {
          id: "partial-1",
          event: "message",
          data: JSON.stringify({
            jsonrpc: "2.0",
            method: "notifications/progress",
            params: { progressToken: "mid-stream", progress: 1, total: 2 },
          }),
        };
        res.flushHeaders();
        res.write(formatSseFrame(partialFrame), () => {
          setTimeout(() => {
            res.socket?.destroy();
          }, 5);
        });

        recorder.record({
          transport: "streamable-http",
          protocolProfile,
          direction: "client->server",
          httpMethod,
          path: reqUrl,
          method: rpcInfo.method,
          toolName: rpcInfo.toolName,
          request: parsedReq,
          headers: reqHeaders,
          responseHeaders: { "content-type": "text/event-stream" },
          status: 200,
          sseFrames: [partialFrame],
          latencyMs: Date.now() - startedAt,
          faultInjected: "sse-drop-mid-stream",
        });
        return;
      }

      // Fault: slow-chunk (or normal delivery)
      const slowDelayMs =
        rpcInfo.method !== "initialize" && rpcInfo.method !== "notifications/initialized"
          ? chaos.getSlowChunkDelayMs(rpcInfo.method)
          : 0;
      if (slowDelayMs > 0) {
        injectedFault = injectedFault ?? "slow-chunk";
      }

      const abortController = new AbortController();
      const onClose = (): void => abortController.abort();
      res.on("close", onClose);

      const safeResHeaders = stripHopByHopResponseHeaders(upstream.headers);
      const bodyless = isBodylessResponse(httpMethod, upstream.status);
      if (slowDelayMs === 0 && !upstream.sseFrames && !bodyless) {
        safeResHeaders["content-length"] = String(Buffer.byteLength(upstream.bodyText, "utf8"));
      }
      res.writeHead(upstream.status, safeResHeaders);

      if (bodyless) {
        if (!res.writableEnded && !res.destroyed) {
          res.end();
        }
      } else if (slowDelayMs > 0) {
        const chunks = upstream.sseFrames
          ? upstream.sseFrames.map(formatSseFrame)
          : splitIntoChunks(upstream.bodyText, Math.max(1, Math.ceil(upstream.bodyText.length / 3)));
        for (const chunk of chunks) {
          const ok = await sleepAbortable(slowDelayMs, abortController.signal);
          if (!ok || res.writableEnded || res.destroyed) {
            break;
          }
          res.write(chunk);
        }
        if (!res.writableEnded && !res.destroyed) {
          res.end();
        }
      } else {
        res.end(upstream.bodyText);
      }

      res.off("close", onClose);

      const resInfo = extractJsonRpcInfo(parsedRes);
      if (resInfo.error?.code === HEADER_MISMATCH_ERROR_CODE && !injectedFault) {
        chaos.recordOwsHeaderViolation("Upstream rejected header with -32020", rpcInfo.method);
      }

      const trackIdempotencyMeta =
        toolExecCount !== undefined &&
        (chaos.hasFault("sse-drop-after-tool-exec") ||
          toolIdempotencyKey !== undefined ||
          toolDroppedAfterExec > 0);
      const exchangeMeta = trackIdempotencyMeta
        ? {
            toolExecutions: toolExecCount,
            droppedAfterExec: toolDroppedAfterExec,
            ...(toolIdempotencyKey ? { idempotencyKey: toolIdempotencyKey } : {}),
            ...(toolIsDuplicate ? { duplicateExecution: true } : {}),
          }
        : undefined;

      recorder.record({
        transport: "streamable-http",
        protocolProfile,
        direction: "client->server",
        httpMethod,
        path: reqUrl,
        method: rpcInfo.method,
        toolName: rpcInfo.toolName,
        request: parsedReq,
        headers: forwardHeaders,
        responseHeaders: upstream.headers,
        status: upstream.status,
        response: parsedRes,
        sseFrames: upstream.sseFrames,
        latencyMs: Date.now() - startedAt,
        faultInjected: injectedFault,
        ...(exchangeMeta ? { meta: exchangeMeta } : {}),
      });
    } catch (err) {
      if (!res.headersSent && !res.destroyed) {
        res.writeHead(502, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            jsonrpc: "2.0",
            id: null,
            error: {
              code: -32603,
              message: `Proxy upstream error: ${err instanceof Error ? err.message : String(err)}`,
            },
          }),
        );
      } else if (!res.writableEnded && !res.destroyed) {
        res.end();
      }
    }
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
    getCassette: () => recorder.getCassette(),
    close: async () => {
      server.closeAllConnections();
      await new Promise<void>((resolve) => server.close(() => resolve()));
      if (activeLiveStreams.size > 0) {
        await Promise.allSettled([...activeLiveStreams]);
      }
      recorder.setMetadata("chaosReport", chaos.getReport());
      const cassette = recorder.flush();
      return cassette;
    },
  };
}

async function proxyLiveSseStream(args: {
  target: URL;
  httpMethod: string;
  reqUrl: string;
  forwardHeaders: Record<string, string>;
  bodyBuf: Buffer;
  parsedReq: unknown;
  rpcInfo: ReturnType<typeof extractJsonRpcInfo>;
  protocolProfile: ProtocolProfile;
  startedAt: number;
  res: ServerResponse;
  recorder: CassetteRecorder;
  chaos: ChaosEngine;
  injectedFault: string | null;
  isSubscriptionStream: boolean;
}): Promise<void> {
  const {
    target,
    httpMethod,
    reqUrl,
    forwardHeaders,
    bodyBuf,
    parsedReq,
    rpcInfo,
    protocolProfile,
    startedAt,
    res,
    recorder,
    chaos,
    injectedFault,
    isSubscriptionStream,
  } = args;

  const isHttps = target.protocol === "https:";
  const requester = isHttps ? httpsRequest : httpRequest;
  const outHeaders = buildUpstreamRequestHeaders(forwardHeaders, bodyBuf.length);

  const finalPath = resolveTargetPath(target, reqUrl);
  const sseParser = new SseParser();
  const utf8Decoder = new StringDecoder("utf8");
  const capturedFrames: SseFrame[] = [];
  let responseStatus = 200;
  let responseHeaders: Record<string, string> = {};
  let cancelledByClient = false;

  await new Promise<void>((resolve) => {
    let finished = false;
    let decompressors: Transform[] = [];
    const onClientClose = (): void => {
      if (!res.writableFinished && !finished) {
        cancelledByClient = true;
        if (isSubscriptionStream) {
          chaos.recordSubscriptionCancelled();
        }
        for (const d of decompressors) {
          d.destroy();
        }
        upReq.destroy();
        finish();
      }
    };

    const finish = (): void => {
      if (finished) return;
      finished = true;
      res.off("close", onClientClose);
      const tail = utf8Decoder.end();
      if (tail) {
        capturedFrames.push(...sseParser.feed(tail));
      }
      capturedFrames.push(...sseParser.flush());
      recorder.record({
        transport: "streamable-http",
        protocolProfile,
        direction: "client->server",
        httpMethod,
        path: reqUrl,
        method: rpcInfo.method,
        toolName: rpcInfo.toolName,
        request: parsedReq,
        headers: forwardHeaders,
        responseHeaders,
        status: responseStatus,
        sseFrames: capturedFrames,
        latencyMs: Date.now() - startedAt,
        faultInjected: injectedFault,
        ...(isSubscriptionStream || cancelledByClient ? { meta: { cancelledByClient } } : {}),
      });
      resolve();
    };

    const upReq = requester(
      {
        hostname: target.hostname,
        port: target.port || (isHttps ? 443 : 80),
        path: finalPath,
        method: httpMethod,
        headers: outHeaders,
      },
      (upRes) => {
        if (finished || res.destroyed) {
          upRes.resume();
          upReq.destroy();
          finish();
          return;
        }
        responseStatus = upRes.statusCode ?? 200;
        responseHeaders = flattenHeaders(upRes.headers);
        decompressors = createDecompressStreamChain(responseHeaders["content-encoding"]);
        if (decompressors.length > 0) {
          delete responseHeaders["content-encoding"];
        }
        const safeHeaders = stripHopByHopResponseHeaders(responseHeaders);
        res.writeHead(responseStatus, safeHeaders);
        if (!res.destroyed) {
          res.flushHeaders();
        }

        let dataStream: NodeJS.ReadableStream = upRes;
        if (decompressors.length > 0) {
          let prev: NodeJS.ReadableStream = upRes;
          for (const d of decompressors) {
            d.on("error", () => {
              if (!res.writableEnded && !res.destroyed) {
                res.end();
              }
              finish();
            });
            prev.pipe(d);
            prev = d;
          }
          dataStream = prev;
        }

        dataStream.on("data", (chunk: Buffer | string) => {
          const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
          const text = utf8Decoder.write(buf);
          capturedFrames.push(...sseParser.feed(text));
          if (!res.writableEnded && !res.destroyed) {
            res.write(buf);
          }
        });
        dataStream.on("end", () => {
          if (!res.writableEnded && !res.destroyed) {
            res.end();
          }
          finish();
        });
        upRes.on("close", () => {
          if (!upRes.complete || decompressors.length === 0) {
            if (!res.writableEnded && !res.destroyed) {
              res.end();
            }
            finish();
          }
        });
        upRes.on("error", () => {
          if (!res.writableEnded && !res.destroyed) {
            res.end();
          }
          finish();
        });
      },
    );

    res.on("close", onClientClose);

    upReq.on("error", () => {
      if (!res.headersSent && !res.destroyed && !cancelledByClient) {
        res.writeHead(502, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: "Upstream stream closed" }));
      } else if (res.headersSent && !res.writableEnded && !res.destroyed) {
        res.end();
      }
      finish();
    });

    if (bodyBuf.length > 0) {
      upReq.write(bodyBuf);
    }
    upReq.end();
  });
}

function splitIntoChunks(text: string, size: number): string[] {
  const out: string[] = [];
  for (let i = 0; i < text.length; i += size) {
    out.push(text.slice(i, i + size));
  }
  return out;
}

function extractFinalRpcFromSse(frames: SseFrame[]): unknown {
  for (let i = frames.length - 1; i >= 0; i--) {
    const data = frames[i]!.data.trim();
    if (!data) continue;
    try {
      const parsed = JSON.parse(data) as Record<string, unknown>;
      if (
        Object.prototype.hasOwnProperty.call(parsed, "result") ||
        Object.prototype.hasOwnProperty.call(parsed, "error")
      ) {
        return parsed;
      }
    } catch {
      // ignore non-JSON frames
    }
  }
  return undefined;
}
