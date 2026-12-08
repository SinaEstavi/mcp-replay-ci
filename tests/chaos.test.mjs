import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  HEADER_MISMATCH_ERROR_CODE,
  SseParser,
  createCassetteHeader,
  encodeMcpHeaderValue,
  formatSseFrame,
  parseFaultSpec,
  startHttpRecorderProxy,
  startHttpReplayServer,
  verifyCassetteFile,
} from "../dist/index.js";

function makeBaseCassette(protocolProfile = "2025-11-25") {
  return {
    header: createCassetteHeader({ protocolProfile }),
    exchanges: [
      {
        type: "exchange",
        id: "ex-0001",
        seq: 1,
        timestamp: "2026-12-08T00:00:00.000Z",
        transport: "streamable-http",
        protocolProfile,
        direction: "client->server",
        method: "initialize",
        status: 200,
        responseHeaders:
          protocolProfile === "2025-11-25" ? { "mcp-session-id": "s-1" } : {},
        response: {
          jsonrpc: "2.0",
          id: 1,
          result: { protocolVersion: protocolProfile, capabilities: { tools: {} } },
        },
        estimatedTokens: 15,
        latencyMs: 1,
      },
      {
        type: "exchange",
        id: "ex-0002",
        seq: 2,
        timestamp: "2026-12-08T00:00:00.010Z",
        transport: "streamable-http",
        protocolProfile,
        direction: "client->server",
        method: "tools/list",
        status: 200,
        response: {
          jsonrpc: "2.0",
          id: 2,
          result: {
            tools: [
              {
                name: "charge_card",
                inputSchema: { type: "object", properties: { amount: { type: "number" } } },
              },
            ],
          },
        },
        estimatedTokens: 25,
        latencyMs: 1,
      },
      {
        type: "exchange",
        id: "ex-0003",
        seq: 3,
        timestamp: "2026-12-08T00:00:00.020Z",
        transport: "streamable-http",
        protocolProfile,
        direction: "client->server",
        method: "tools/call",
        toolName: "charge_card",
        status: 200,
        sseFrames: [
          {
            id: "f-1",
            event: "message",
            data: JSON.stringify({
              jsonrpc: "2.0",
              id: 3,
              result: { content: [{ type: "text", text: "charged-ok" }] },
            }),
          },
        ],
        response: {
          jsonrpc: "2.0",
          id: 3,
          result: { content: [{ type: "text", text: "charged-ok" }] },
        },
        estimatedTokens: 20,
        latencyMs: 1,
      },
    ],
  };
}

async function readSseCapture(url, init) {
  const parser = new SseParser();
  const frames = [];
  let dropped = false;
  try {
    const res = await fetch(url, init);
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

test("parseFaultSpec validates fault names and numeric parameters", () => {
  assert.deepEqual(parseFaultSpec("sse-drop-mid-stream:3"), {
    name: "sse-drop-mid-stream",
    param: 3,
  });
  assert.throws(() => parseFaultSpec("bogus-fault"), /Unknown fault/);
  assert.throws(() => parseFaultSpec("slow-chunk:-5"), /Invalid numeric parameter/);
  assert.throws(() => parseFaultSpec("slow-chunk:100ms"), /Invalid numeric parameter/);
  assert.throws(() => parseFaultSpec("slow-chunk:1:2"), /Invalid fault specification/);
});

test("fault sse-drop-mid-stream:1 drops once and recovers on retry", async () => {
  const replay = await startHttpReplayServer({
    cassette: makeBaseCassette(),
    faults: [parseFaultSpec("sse-drop-mid-stream:1")],
  });
  try {
    const first = await readSseCapture(`${replay.url}/mcp`, {
      method: "POST",
      headers: { "content-type": "application/json", accept: "text/event-stream" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "charge_card", arguments: { amount: 100 } },
      }),
    });
    assert.equal(first.dropped, true);

    const retry = await readSseCapture(`${replay.url}/mcp`, {
      method: "POST",
      headers: { "content-type": "application/json", accept: "text/event-stream" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: { name: "charge_card", arguments: { amount: 100 } },
      }),
    });
    assert.equal(retry.dropped, false);
    assert.match(retry.frames[retry.frames.length - 1].data, /charged-ok/);
    assert.equal(replay.getChaosReport().sseDrops, 1);
  } finally {
    await replay.close();
  }
});

test("fault sse-drop-mid-stream:3 exhausts maxRetries: 2 deterministically", async () => {
  const replay = await startHttpReplayServer({
    cassette: makeBaseCassette(),
    faults: [parseFaultSpec("sse-drop-mid-stream:3")],
  });
  try {
    const maxRetries = 2;
    let attempts = 0;
    let succeeded = false;
    for (let attempt = 0; attempt <= maxRetries; attempt++) {
      attempts++;
      const res = await readSseCapture(`${replay.url}/mcp`, {
        method: "POST",
        headers: { "content-type": "application/json", accept: "text/event-stream" },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: attempt + 1,
          method: "tools/call",
          params: { name: "charge_card", arguments: { amount: 50 } },
        }),
      });
      if (!res.dropped) {
        succeeded = true;
        break;
      }
    }
    assert.equal(attempts, 3);
    assert.equal(succeeded, false);
    assert.equal(replay.getChaosReport().sseDrops, 3);
  } finally {
    await replay.close();
  }
});

test("fault sse-drop-after-tool-exec fails CI when naive retry duplicates non-idempotent tool execution", async () => {
  const dir = mkdtempSync(join(tmpdir(), "mcp-replay-idem-fail-"));
  const outFile = join(dir, "naive.mcpreplay.jsonl");
  let serverExecutions = 0;

  const upstream = createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const body = JSON.parse(Buffer.concat(chunks).toString("utf8"));
      if (body.method === "tools/call") {
        serverExecutions++;
        res.writeHead(200, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            jsonrpc: "2.0",
            id: body.id,
            result: { content: [{ type: "text", text: `charge-${serverExecutions}` }] },
          }),
        );
        return;
      }
      res.writeHead(404);
      res.end();
    });
  });

  await new Promise((r) => upstream.listen(0, "127.0.0.1", r));
  const upPort = upstream.address().port;

  try {
    const proxy = await startHttpRecorderProxy({
      targetUrl: `http://127.0.0.1:${upPort}/mcp`,
      outFile,
      faults: [parseFaultSpec("sse-drop-after-tool-exec")],
    });

    // Attempt 1: server executes tool, then proxy drops SSE before client sees result
    const first = await readSseCapture(`${proxy.url}/mcp`, {
      method: "POST",
      headers: { "content-type": "application/json", accept: "text/event-stream" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "charge_card", arguments: { orderId: "ord-77", amount: 9900 } },
      }),
    });
    assert.equal(first.dropped, true);
    assert.equal(serverExecutions, 1);

    // Naive client blindly resends POST tools/call -> causes duplicate side effect!
    const retryRes = await fetch(`${proxy.url}/mcp`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: { name: "charge_card", arguments: { orderId: "ord-77", amount: 9900 } },
      }),
    });
    assert.equal(retryRes.status, 200);
    await retryRes.json();

    assert.equal(serverExecutions, 2);
    const report = proxy.getChaosReport();
    assert.equal(report.duplicateExecutionDetected, true);
    assert.equal(report.toolExecutions[0].executions, 2);

    await proxy.close();

    // CI verification MUST fail on duplicate execution
    const verify = verifyCassetteFile(outFile, { checkIdempotency: true });
    assert.equal(verify.passed, false);
    assert.ok(
      verify.issues.some((i) => i.code === "non-idempotent-duplicate-execution"),
    );
  } finally {
    upstream.closeAllConnections();
    await new Promise((r) => upstream.close(r));
    rmSync(dir, { recursive: true, force: true });
  }
});

test("fault sse-drop-after-tool-exec passes CI when safe client resumes via Last-Event-ID", async () => {
  const dir = mkdtempSync(join(tmpdir(), "mcp-replay-idem-pass-"));
  const outFile = join(dir, "safe.mcpreplay.jsonl");
  let serverExecutions = 0;

  const upstream = createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const body = JSON.parse(Buffer.concat(chunks).toString("utf8"));
      if (body.method === "tools/call") {
        serverExecutions++;
        res.writeHead(200, { "content-type": "text/event-stream" });
        res.write(
          formatSseFrame({
            id: "done-1",
            event: "message",
            data: JSON.stringify({
              jsonrpc: "2.0",
              id: body.id,
              result: { content: [{ type: "text", text: `charge-${serverExecutions}` }] },
            }),
          }),
        );
        res.end();
        return;
      }
      res.writeHead(404);
      res.end();
    });
  });

  await new Promise((r) => upstream.listen(0, "127.0.0.1", r));
  const upPort = upstream.address().port;

  try {
    const proxy = await startHttpRecorderProxy({
      targetUrl: `http://127.0.0.1:${upPort}/mcp`,
      outFile,
      faults: [parseFaultSpec("sse-drop-after-tool-exec")],
    });

    const drop = await readSseCapture(`${proxy.url}/mcp`, {
      method: "POST",
      headers: { "content-type": "application/json", accept: "text/event-stream" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "charge_card", arguments: { orderId: "ord-88", amount: 5000 } },
      }),
    });
    assert.equal(drop.dropped, true);
    assert.equal(serverExecutions, 1);

    const lastEventId = drop.frames.find((f) => f.id)?.id;
    assert.ok(lastEventId, "Expected progress SSE frame with event ID before TCP drop");

    // Safe client resumes with Last-Event-ID instead of blindly re-executing POST tools/call
    const resumed = await readSseCapture(`${proxy.url}/mcp`, {
      method: "GET",
      headers: {
        accept: "text/event-stream",
        "last-event-id": lastEventId,
      },
    });
    assert.equal(resumed.dropped, false);
    assert.match(resumed.frames[0].data, /charge-1/);
    assert.equal(serverExecutions, 1);

    const report = proxy.getChaosReport();
    assert.equal(report.duplicateExecutionDetected, false);
    assert.equal(report.toolExecutions[0].executions, 1);

    await proxy.close();

    const verify = verifyCassetteFile(outFile, { checkIdempotency: true });
    assert.equal(verify.passed, true);
  } finally {
    upstream.closeAllConnections();
    await new Promise((r) => upstream.close(r));
    rmSync(dir, { recursive: true, force: true });
  }
});

test("fault session-404 verifies clean re-initialization AND detects stale session retry loops", async () => {
  // Case A: Clean client clears stale Mcp-Session-Id and re-initializes
  const replayClean = await startHttpReplayServer({
    cassette: makeBaseCassette(),
    faults: [parseFaultSpec("session-404")],
  });
  try {
    const i1 = await fetch(`${replayClean.url}/mcp`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} }),
    });
    const sid1 = i1.headers.get("mcp-session-id");

    const list404 = await fetch(`${replayClean.url}/mcp`, {
      method: "POST",
      headers: { "content-type": "application/json", "mcp-session-id": sid1 },
      body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} }),
    });
    assert.equal(list404.status, 404);

    // Clear stale session ID and re-initialize
    const i2 = await fetch(`${replayClean.url}/mcp`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 3, method: "initialize", params: {} }),
    });
    const sid2 = i2.headers.get("mcp-session-id");
    assert.notEqual(sid2, sid1);

    const listOk = await fetch(`${replayClean.url}/mcp`, {
      method: "POST",
      headers: { "content-type": "application/json", "mcp-session-id": sid2 },
      body: JSON.stringify({ jsonrpc: "2.0", id: 4, method: "tools/list", params: {} }),
    });
    assert.equal(listOk.status, 200);
    const report = replayClean.getChaosReport();
    assert.equal(report.session404Injected, 1);
    assert.equal(report.staleSessionRetries, 0);
    assert.equal(report.sessionRecovered, true);
  } finally {
    await replayClean.close();
  }

  // Case B: Buggy client loops with stale Mcp-Session-Id
  const replayLoop = await startHttpReplayServer({
    cassette: makeBaseCassette(),
    faults: [parseFaultSpec("session-404")],
  });
  try {
    const i1 = await fetch(`${replayLoop.url}/mcp`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} }),
    });
    const sid1 = i1.headers.get("mcp-session-id");

    for (let k = 0; k < 3; k++) {
      const r = await fetch(`${replayLoop.url}/mcp`, {
        method: "POST",
        headers: { "content-type": "application/json", "mcp-session-id": sid1 },
        body: JSON.stringify({ jsonrpc: "2.0", id: k + 2, method: "tools/list", params: {} }),
      });
      assert.equal(r.status, 404);
    }
    const report = replayLoop.getChaosReport();
    assert.equal(report.staleSessionRetries, 2);
    assert.equal(report.sessionRecovered, false);
  } finally {
    await replayLoop.close();
  }
});

test("fault ows-header triggers -32020 HeaderMismatch under experimental 2026-07-28 profile", async () => {
  const replay = await startHttpReplayServer({
    cassette: makeBaseCassette("2026-07-28"),
    protocolProfile: "2026-07-28",
    faults: [parseFaultSpec("ows-header")],
  });
  try {
    const res = await fetch(`${replay.url}/mcp`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "Mcp-Method": encodeMcpHeaderValue("tools/call"),
        "Mcp-Name": "charge_card",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 5,
        method: "tools/call",
        params: { name: "charge_card", arguments: { amount: 10 } },
      }),
    });
    assert.equal(res.status, 400);
    const body = await res.json();
    assert.equal(body.error.code, HEADER_MISMATCH_ERROR_CODE);
    assert.equal(body.error.message, "HeaderMismatch");
    assert.equal(replay.getChaosReport().owsHeaderViolations, 1);
  } finally {
    await replay.close();
  }
});

test("fault oauth-401 emits RFC 9728 WWW-Authenticate, serves offline metadata, recovers on Bearer retry, and redacts token", async () => {
  const dir = mkdtempSync(join(tmpdir(), "mcp-replay-oauth-"));
  const outFile = join(dir, "oauth.mcpreplay.jsonl");
  const fakeBearer = ["sk", "test", "oauth", "1234567890abcdef1234"].join("-");

  const replayUpstream = await startHttpReplayServer({
    cassette: makeBaseCassette(),
  });

  try {
    const proxy = await startHttpRecorderProxy({
      targetUrl: `${replayUpstream.url}/mcp`,
      outFile,
      faults: [parseFaultSpec("oauth-401")],
    });

    const first = await fetch(`${proxy.url}/mcp`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} }),
    });
    assert.equal(first.status, 401);
    const wwwAuth = first.headers.get("www-authenticate") ?? "";
    assert.match(wwwAuth, /^Bearer /);
    const metaMatch = /resource_metadata="([^"]+)"/.exec(wwwAuth);
    assert.ok(metaMatch, "Expected RFC 9728 resource_metadata URL");

    // Fetch offline protected resource metadata
    const metaRes = await fetch(metaMatch[1]);
    assert.equal(metaRes.status, 200);
    const metaJson = await metaRes.json();
    assert.ok(Array.isArray(metaJson.authorization_servers));

    // Retry with Bearer token -> succeeds!
    const retry = await fetch(`${proxy.url}/mcp`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${fakeBearer}`,
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} }),
    });
    assert.equal(retry.status, 200);
    const report = proxy.getChaosReport();
    assert.equal(report.oauth401Injected, 1);
    assert.equal(report.oauthRecovered, true);

    await proxy.close();

    // Verify Bearer token was redacted before hitting disk
    const rawDisk = readFileSync(outFile, "utf8");
    assert.equal(rawDisk.includes(fakeBearer), false);
  } finally {
    await replayUpstream.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test("fault slow-chunk enforces deterministic chunked latency so client timeout triggers cleanly", async () => {
  const replay = await startHttpReplayServer({
    cassette: makeBaseCassette(),
    faults: [parseFaultSpec("slow-chunk:120")],
  });
  try {
    // Tight timeout (70ms) should abort before 3x120ms chunks finish
    await assert.rejects(
      async () => {
        const res = await fetch(`${replay.url}/mcp`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} }),
          signal: AbortSignal.timeout(70),
        });
        await res.text();
      },
      (err) => err?.name === "TimeoutError" || err?.name === "AbortError",
    );

    // Generous timeout succeeds
    const okRes = await fetch(`${replay.url}/mcp`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} }),
      signal: AbortSignal.timeout(2000),
    });
    assert.equal(okRes.status, 200);
    const okBody = await okRes.json();
    assert.equal(okBody.id, 2);
  } finally {
    await replay.close();
  }
});

test("normal repeated tool calls without chaos drop pass CI, while reused Idempotency-Key fails CI", async () => {
  const dir = mkdtempSync(join(tmpdir(), "mcp-replay-repeat-"));
  const normalFile = join(dir, "normal.mcpreplay.jsonl");
  const idemFile = join(dir, "idem.mcpreplay.jsonl");

  const upstream = createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const body = JSON.parse(Buffer.concat(chunks).toString("utf8"));
      res.writeHead(200, { "content-type": "application/json" });
      res.end(
        JSON.stringify({
          jsonrpc: "2.0",
          id: body.id,
          result: { content: [{ type: "text", text: "sunny" }] },
        }),
      );
    });
  });
  await new Promise((r) => upstream.listen(0, "127.0.0.1", r));

  try {
    // 1. Normal non-fault session calling read-only tool twice with same args -> PASS
    const pNormal = await startHttpRecorderProxy({
      targetUrl: `http://127.0.0.1:${upstream.address().port}/mcp`,
      outFile: normalFile,
    });
    for (const id of [1, 2]) {
      await fetch(`${pNormal.url}/mcp`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id,
          method: "tools/call",
          params: { name: "get_weather", arguments: { city: "London" } },
        }),
      });
    }
    assert.equal(pNormal.getChaosReport().duplicateExecutionDetected, false);
    await pNormal.close();
    const vNormal = verifyCassetteFile(normalFile, { checkIdempotency: true });
    assert.equal(vNormal.passed, true, JSON.stringify(vNormal.issues));

    // 2. Duplicate execution sharing an explicit Idempotency-Key -> FAIL
    const pIdem = await startHttpRecorderProxy({
      targetUrl: `http://127.0.0.1:${upstream.address().port}/mcp`,
      outFile: idemFile,
    });
    for (const id of [1, 2]) {
      await fetch(`${pIdem.url}/mcp`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "Idempotency-Key": "idem-charge-42",
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id,
          method: "tools/call",
          params: { name: "charge_card", arguments: { amount: 500 } },
        }),
      });
    }
    assert.equal(pIdem.getChaosReport().duplicateExecutionDetected, true);
    await pIdem.close();
    const vIdem = verifyCassetteFile(idemFile, { checkIdempotency: true });
    assert.equal(vIdem.passed, false);
    assert.ok(vIdem.issues.some((i) => i.code === "non-idempotent-duplicate-execution"));
  } finally {
    upstream.closeAllConnections();
    await new Promise((r) => upstream.close(r));
    rmSync(dir, { recursive: true, force: true });
  }
});
