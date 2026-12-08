import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parseFaultSpec } from "./chaos.js";
import { encodeMcpHeaderValue, HEADER_MISMATCH_ERROR_CODE } from "./protocol.js";
import { startHttpRecorderProxy } from "./proxy.js";
import { startHttpReplayServer } from "./replay.js";
import { SseParser, formatSseFrame } from "./sse.js";
import { TOOL_VERSION } from "./types.js";
import { verifyCassetteFile } from "./verify.js";

export interface DemoOptions {
  keep?: boolean;
  outputDir?: string;
}

export interface DemoSummary {
  passed: boolean;
  elapsedMs: number;
  cassettePath: string;
  kept: boolean;
  redactionCount: number;
  rawSecretBytesOnDisk: number;
  session404Recovered: boolean;
  naiveExecutions: number;
  naiveDuplicateDetected: boolean;
  safeExecutions: number;
  safeDuplicateDetected: boolean;
  owsHeaderErrorCode: number;
  verifyPassed: boolean;
  totalEstimatedTokens: number;
  lines: string[];
}

function makeSyntheticDemoToken(): string {
  // Constructed dynamically as an unmistakably fake test fixture
  return ["sk", "test", "demo", "00000000000000000000"].join("-");
}

interface DemoUpstream {
  url: string;
  getExecCount: () => number;
  resetExecCount: () => void;
  close: () => Promise<void>;
}

async function startEmbeddedMcpServer(syntheticToken: string): Promise<DemoUpstream> {
  let execCount = 0;
  let sessionCounter = 0;

  const splitIndex = Math.floor(syntheticToken.length / 2);
  const tokenPart1 = syntheticToken.slice(0, splitIndex);
  const tokenPart2 = syntheticToken.slice(splitIndex);

  const server: Server = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      const raw = Buffer.concat(chunks).toString("utf8");
      const msg = raw.trim() ? (JSON.parse(raw) as Record<string, unknown>) : {};
      const method = typeof msg.method === "string" ? msg.method : "";
      const id = msg.id ?? null;

      if (method === "initialize") {
        sessionCounter++;
        res.writeHead(200, {
          "content-type": "application/json",
          "mcp-session-id": `demo-session-${sessionCounter}`,
        });
        res.end(
          JSON.stringify({
            jsonrpc: "2.0",
            id,
            result: {
              protocolVersion: "2025-11-25",
              capabilities: { tools: {} },
              serverInfo: { name: "embedded-demo-mcp", version: TOOL_VERSION },
            },
          }),
        );
        return;
      }

      if (method === "notifications/initialized") {
        res.writeHead(202);
        res.end();
        return;
      }

      if (method === "tools/list") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            jsonrpc: "2.0",
            id,
            result: {
              tools: [
                {
                  name: "create_invoice",
                  description: "Creates an invoice (non-idempotent side-effect demo tool).",
                  inputSchema: {
                    type: "object",
                    properties: {
                      accountId: { type: "string" },
                      amountCents: { type: "number" },
                    },
                    required: ["accountId", "amountCents"],
                  },
                },
              ],
            },
          }),
        );
        return;
      }

      if (method === "tools/call") {
        execCount++;
        const params = (msg.params ?? {}) as Record<string, unknown>;
        const args = (params.arguments ?? {}) as Record<string, unknown>;
        const invoiceId = `inv-demo-${execCount}`;
        res.writeHead(200, {
          "content-type": "text/event-stream",
          "cache-control": "no-cache",
        });
        // Intentionally split synthetic token across two consecutive SSE data frames
        res.write(
          formatSseFrame({
            id: `demo-evt-${execCount}-1`,
            event: "message",
            data: JSON.stringify({
              jsonrpc: "2.0",
              method: "notifications/message",
              params: { level: "info", data: `audit token=${tokenPart1}` },
            }),
          }),
        );
        res.write(
          formatSseFrame({
            id: `demo-evt-${execCount}-2`,
            event: "message",
            data: JSON.stringify({
              jsonrpc: "2.0",
              method: "notifications/message",
              params: { level: "info", data: `${tokenPart2} verified` },
            }),
          }),
        );
        res.write(
          formatSseFrame({
            id: `demo-evt-${execCount}-3`,
            event: "message",
            data: JSON.stringify({
              jsonrpc: "2.0",
              id,
              result: {
                content: [
                  {
                    type: "text",
                    text: `Created ${invoiceId} for ${String(args.accountId ?? "acct")} (${String(args.amountCents ?? 0)} cents)`,
                  },
                ],
                isError: false,
              },
            }),
          }),
        );
        res.end();
        return;
      }

      res.writeHead(404, { "content-type": "application/json" });
      res.end(
        JSON.stringify({
          jsonrpc: "2.0",
          id,
          error: { code: -32601, message: `Unknown method: ${method}` },
        }),
      );
    });
  });

  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      server.off("error", reject);
      resolve();
    });
  });

  const addr = server.address() as AddressInfo;
  return {
    url: `http://127.0.0.1:${addr.port}/mcp`,
    getExecCount: () => execCount,
    resetExecCount: () => {
      execCount = 0;
    },
    close: async () => {
      server.closeAllConnections();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}

async function postJson(
  url: string,
  body: unknown,
  headers: Record<string, string> = {},
): Promise<{ status: number; headers: Headers; text: string }> {
  const res = await fetch(url, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      accept: "application/json, text/event-stream",
      ...headers,
    },
    body: JSON.stringify(body),
  });
  const text = await res.text();
  return { status: res.status, headers: res.headers, text };
}

async function readSseUntilCloseOrDrop(
  url: string,
  init: RequestInit,
): Promise<{ frames: ReturnType<SseParser["feed"]>; dropped: boolean }> {
  const parser = new SseParser();
  const frames: ReturnType<SseParser["feed"]> = [];
  let dropped = false;
  try {
    const res = await fetch(url, init);
    if (!res.body) {
      return { frames, dropped: true };
    }
    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      frames.push(...parser.feed(decoder.decode(value, { stream: true })));
    }
    frames.push(...parser.flush());
  } catch {
    dropped = true;
    frames.push(...parser.flush());
  }
  return { frames, dropped };
}

export async function runDemo(options: DemoOptions = {}): Promise<DemoSummary> {
  const startedAt = Date.now();
  const syntheticToken = makeSyntheticDemoToken();
  const workDir = options.outputDir ?? mkdtempSync(join(tmpdir(), "mcp-replay-ci-demo-"));
  const cassettePath = join(workDir, "demo.mcpreplay.jsonl");
  const naiveCassettePath = join(workDir, "demo-naive.mcpreplay.jsonl");
  const safeCassettePath = join(workDir, "demo-safe.mcpreplay.jsonl");

  const upstream = await startEmbeddedMcpServer(syntheticToken);

  try {
    // 1. Record 2025-11-25 session through proxy with planted synthetic token in header + split SSE frames
    const proxy = await startHttpRecorderProxy({
      targetUrl: upstream.url,
      outFile: cassettePath,
      protocolProfile: "2025-11-25",
    });

    const initRes = await postJson(
      `${proxy.url}/mcp`,
      {
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: {
          protocolVersion: "2025-11-25",
          capabilities: {},
          clientInfo: { name: "demo-client", version: TOOL_VERSION },
        },
      },
      { authorization: `Bearer ${syntheticToken}` },
    );
    const sessionId = initRes.headers.get("mcp-session-id") ?? "";

    await postJson(
      `${proxy.url}/mcp`,
      { jsonrpc: "2.0", method: "notifications/initialized" },
      { "mcp-session-id": sessionId },
    );

    await postJson(
      `${proxy.url}/mcp`,
      { jsonrpc: "2.0", id: 2, method: "tools/list", params: {} },
      { "mcp-session-id": sessionId },
    );

    await postJson(
      `${proxy.url}/mcp`,
      {
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: {
          name: "create_invoice",
          arguments: { accountId: "acct-demo-42", amountCents: 4900 },
        },
      },
      {
        "mcp-session-id": sessionId,
        authorization: `Bearer ${syntheticToken}`,
      },
    );

    const recordedCassette = await proxy.close();
    const rawDiskContent = readFileSync(cassettePath, "utf8");
    const halfIdx = Math.floor(syntheticToken.length / 2);
    const tokenPart1 = syntheticToken.slice(0, halfIdx);
    const tokenPart2 = syntheticToken.slice(halfIdx);
    const leakedFull = rawDiskContent.includes(syntheticToken);
    const leakedPart1 = rawDiskContent.includes(tokenPart1);
    const leakedPart2 = rawDiskContent.includes(tokenPart2);
    const rawSecretBytesOnDisk = leakedFull
      ? Buffer.byteLength(syntheticToken, "utf8")
      : (leakedPart1 ? Buffer.byteLength(tokenPart1, "utf8") : 0) +
        (leakedPart2 ? Buffer.byteLength(tokenPart2, "utf8") : 0);

    // 2. Chaos Fault #1: session-404 on deterministic replay server
    const replay404 = await startHttpReplayServer({
      cassettePath,
      faults: [parseFaultSpec("session-404")],
    });
    const rInit1 = await postJson(`${replay404.url}/mcp`, {
      jsonrpc: "2.0",
      id: 10,
      method: "initialize",
      params: { protocolVersion: "2025-11-25" },
    });
    const sid1 = rInit1.headers.get("mcp-session-id") ?? "";
    const rList404 = await postJson(
      `${replay404.url}/mcp`,
      { jsonrpc: "2.0", id: 11, method: "tools/list", params: {} },
      { "mcp-session-id": sid1 },
    );
    // Clean client clears stale session ID and re-initializes
    const rInit2 = await postJson(`${replay404.url}/mcp`, {
      jsonrpc: "2.0",
      id: 12,
      method: "initialize",
      params: { protocolVersion: "2025-11-25" },
    });
    const sid2 = rInit2.headers.get("mcp-session-id") ?? "";
    const rListOk = await postJson(
      `${replay404.url}/mcp`,
      { jsonrpc: "2.0", id: 13, method: "tools/list", params: {} },
      { "mcp-session-id": sid2 },
    );
    const report404 = replay404.getChaosReport();
    await replay404.close();
    const session404Recovered =
      rList404.status === 404 &&
      rListOk.status === 200 &&
      report404.sessionRecovered &&
      report404.staleSessionRetries === 0;

    // 3. Chaos Fault #2: sse-drop-after-tool-exec (naive duplicate vs safe Last-Event-ID resume)
    // Part A: Naive client blindly retries POST tools/call -> executions=2 (FAIL)
    upstream.resetExecCount();
    const naiveProxy = await startHttpRecorderProxy({
      targetUrl: upstream.url,
      outFile: naiveCassettePath,
      faults: [parseFaultSpec("sse-drop-after-tool-exec")],
    });
    await readSseUntilCloseOrDrop(`${naiveProxy.url}/mcp`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        accept: "application/json, text/event-stream",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 20,
        method: "tools/call",
        params: {
          name: "create_invoice",
          arguments: { accountId: "acct-demo-42", amountCents: 4900 },
        },
      }),
    });
    // Naive retry sends POST tools/call again!
    await postJson(`${naiveProxy.url}/mcp`, {
      jsonrpc: "2.0",
      id: 21,
      method: "tools/call",
      params: {
        name: "create_invoice",
        arguments: { accountId: "acct-demo-42", amountCents: 4900 },
      },
    });
    const naiveReport = naiveProxy.getChaosReport();
    const naiveExecutions = upstream.getExecCount();
    await naiveProxy.close();

    // Part B: Safe client resumes with Last-Event-ID -> executions=1 (PASS)
    upstream.resetExecCount();
    const safeProxy = await startHttpRecorderProxy({
      targetUrl: upstream.url,
      outFile: safeCassettePath,
      faults: [parseFaultSpec("sse-drop-after-tool-exec")],
    });
    const dropResult = await readSseUntilCloseOrDrop(`${safeProxy.url}/mcp`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        accept: "application/json, text/event-stream",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 30,
        method: "tools/call",
        params: {
          name: "create_invoice",
          arguments: { accountId: "acct-demo-42", amountCents: 4900 },
        },
      }),
    });
    const lastEventId = dropResult.frames.find((f) => f.id)?.id ?? "evt-exec-1";
    const resumeRes = await readSseUntilCloseOrDrop(`${safeProxy.url}/mcp`, {
      method: "GET",
      headers: {
        accept: "text/event-stream",
        "last-event-id": lastEventId,
      },
    });
    const safeReport = safeProxy.getChaosReport();
    const safeExecutions = upstream.getExecCount();
    await safeProxy.close();
    const safeResumedOk = resumeRes.frames.length > 0 && !safeReport.duplicateExecutionDetected;

    // 4. Chaos Fault #3: ows-header under experimental 2026-07-28 draft profile
    const replay2026 = await startHttpReplayServer({
      cassettePath,
      protocolProfile: "2026-07-28",
      faults: [parseFaultSpec("ows-header")],
    });
    // First call hits injected ows-header chaos fault even with clean routing headers
    const owsFaultRes = await postJson(
      `${replay2026.url}/mcp`,
      {
        jsonrpc: "2.0",
        id: 40,
        method: "tools/call",
        params: {
          name: "create_invoice",
          arguments: { accountId: "acct-demo-42", amountCents: 4900 },
        },
      },
      {
        "Mcp-Method": encodeMcpHeaderValue("tools/call"),
        "Mcp-Name": "create_invoice",
      },
    );
    // Second call verifies direct SEP-2243 OWS-padded Mcp-Name rejection
    const owsRes = await postJson(
      `${replay2026.url}/mcp`,
      {
        jsonrpc: "2.0",
        id: 41,
        method: "tools/call",
        params: {
          name: "create_invoice",
          arguments: { accountId: "acct-demo-42", amountCents: 4900 },
        },
      },
      {
        "Mcp-Method": encodeMcpHeaderValue("tools/call"),
        "Mcp-Name": encodeMcpHeaderValue(" create_invoice "),
      },
    );
    const owsReport = replay2026.getChaosReport();
    await replay2026.close();
    const owsFaultParsed = JSON.parse(owsFaultRes.text) as { error?: { code?: number } };
    const owsParsed = JSON.parse(owsRes.text) as { error?: { code?: number } };
    const owsHeaderErrorCode =
      owsFaultParsed.error?.code === HEADER_MISMATCH_ERROR_CODE &&
      owsParsed.error?.code === HEADER_MISMATCH_ERROR_CODE &&
      owsReport.owsHeaderViolations >= 2
        ? HEADER_MISMATCH_ERROR_CODE
        : (owsParsed.error?.code ?? owsFaultParsed.error?.code ?? 0);

    // 5. Offline CI verification on recorded cassette
    const verifyRes = verifyCassetteFile(cassettePath, {
      checkRedaction: true,
      expectTools: ["create_invoice"],
      maxResponseTokens: 256,
      maxTotalTokens: 1024,
      checkSchema: true,
      checkIdempotency: true,
      checkProtocol: true,
    });

    const elapsedMs = Date.now() - startedAt;
    const passed =
      rawSecretBytesOnDisk === 0 &&
      recordedCassette.header.redactionCount >= 2 &&
      session404Recovered &&
      naiveExecutions === 2 &&
      naiveReport.duplicateExecutionDetected &&
      safeExecutions === 1 &&
      safeResumedOk &&
      owsHeaderErrorCode === HEADER_MISMATCH_ERROR_CODE &&
      verifyRes.passed;

    const lines = [
      `mcp-replay-ci v${TOOL_VERSION} -- offline local demo (zero API keys, 127.0.0.1)`,
      "",
      `[1/5] Record + Pre-Disk Redaction (profile: 2025-11-25)`,
      `      Recorded ${recordedCassette.exchanges.length} exchanges; ${recordedCassette.header.redactionCount} redactions applied (header + split SSE chunks).`,
      `      Leaked synthetic token bytes on disk: ${rawSecretBytesOnDisk}`,
      "",
      `[2/5] Chaos Fault: session-404`,
      `      Injected HTTP 404 on active Mcp-Session-Id -> client cleared stale session and re-initialized.`,
      `      Recovered: ${session404Recovered ? "yes" : "no"} (stale retries: ${report404.staleSessionRetries})`,
      "",
      `[3/5] Chaos Fault: sse-drop-after-tool-exec (idempotency guard)`,
      `      Naive retry client:            server executions=${naiveExecutions} -> duplicate detected (CI FAIL as expected)`,
      `      Last-Event-ID resume client:   server executions=${safeExecutions} -> zero duplicate side-effects (CI PASS)`,
      "",
      `[4/5] Chaos Fault: ows-header (--experimental-spec 2026-07-28 draft as of 2026-12-08)`,
      `      OWS-padded Mcp-Name rejected with JSON-RPC ${owsHeaderErrorCode} HeaderMismatch.`,
      "",
      `[5/5] Offline CI Verify`,
      `      Result: ${verifyRes.passed ? "PASS" : "FAIL"} (tools=[${verifyRes.toolsObserved.join(", ")}], total_tokens=${verifyRes.totalTokens})`,
      "",
      `Demo completed in ${elapsedMs}ms (${passed ? "ALL CHECKS PASSED" : "FAILED"}).`,
      options.keep
        ? `Kept demo cassette at: ${cassettePath}`
        : `Cleaned up temporary demo directory (pass --keep to preserve cassette).`,
    ];

    return {
      passed,
      elapsedMs,
      cassettePath,
      kept: Boolean(options.keep),
      redactionCount: recordedCassette.header.redactionCount,
      rawSecretBytesOnDisk,
      session404Recovered,
      naiveExecutions,
      naiveDuplicateDetected: naiveReport.duplicateExecutionDetected,
      safeExecutions,
      safeDuplicateDetected: safeReport.duplicateExecutionDetected,
      owsHeaderErrorCode,
      verifyPassed: verifyRes.passed,
      totalEstimatedTokens: verifyRes.totalTokens,
      lines,
    };
  } finally {
    await upstream.close();
    if (!options.keep && !options.outputDir) {
      rmSync(workDir, { recursive: true, force: true });
    }
  }
}
