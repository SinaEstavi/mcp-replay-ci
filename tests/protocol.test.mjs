import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  HEADER_MISMATCH_ERROR_CODE,
  META_CLIENT_CAPABILITIES,
  META_PROTOCOL_VERSION,
  createCassetteHeader,
  decodeMcpHeaderValue,
  encodeMcpHeaderValue,
  formatSseFrame,
  getSpecSnapshot,
  isValidRfc9110Token,
  parseFaultSpec,
  parseProtocolProfile,
  startHttpRecorderProxy,
  startHttpReplayServer,
  validateExchangeProtocol,
  validateMcpRoutingHeaders,
} from "../dist/index.js";

test("protocol profiles expose stable 2025-11-25 and dated experimental 2026-07-28 draft snapshot", () => {
  assert.equal(parseProtocolProfile(undefined), "2025-11-25");
  assert.equal(getSpecSnapshot("2025-11-25"), "2025-11-25");
  assert.equal(parseProtocolProfile("2026-07-28"), "2026-07-28");
  assert.equal(getSpecSnapshot("2026-07-28"), "2026-07-28 draft as of 2026-12-08");
  assert.throws(() => parseProtocolProfile("2099-01-01"), /Unsupported protocol profile/);
});

test("SEP-2243 RFC 9110 1*tchar validation and Base64 UTF-8 round-trip encoding", () => {
  assert.equal(isValidRfc9110Token("tools/call"), false); // '/' is not RFC 9110 tchar
  assert.equal(isValidRfc9110Token("create_invoice-v1"), true);
  assert.equal(isValidRfc9110Token(" create_invoice"), false);

  const encodedAscii = encodeMcpHeaderValue("create_invoice");
  assert.equal(encodedAscii, "create_invoice");
  assert.deepEqual(decodeMcpHeaderValue(encodedAscii), {
    ok: true,
    value: "create_invoice",
    encoding: "tchar",
  });

  const encodedUtf8 = encodeMcpHeaderValue("get_café_menu");
  assert.match(encodedUtf8, /^base64:/);
  assert.deepEqual(decodeMcpHeaderValue(encodedUtf8), {
    ok: true,
    value: "get_café_menu",
    encoding: "base64",
  });

  // Leading/trailing OWS rejected directly
  const owsRes = decodeMcpHeaderValue(" create_invoice ");
  assert.equal(owsRes.ok, false);
  assert.equal(owsRes.reason, "ows-whitespace-violation");

  // Malformed Base64 rejected
  const badB64 = decodeMcpHeaderValue("base64:%%%not-valid%%%");
  assert.equal(badB64.ok, false);
  assert.equal(badB64.reason, "invalid-base64");
});

test("SEP-2243 validateMcpRoutingHeaders returns -32020 HeaderMismatch on OWS or mismatch", () => {
  const rpcBody = {
    jsonrpc: "2.0",
    id: 1,
    method: "tools/call",
    params: { name: "create_invoice", arguments: {} },
  };

  // Valid encoded Mcp-Method (base64 because '/' is not tchar) + raw Mcp-Name
  const okRes = validateMcpRoutingHeaders(
    {
      "Mcp-Method": encodeMcpHeaderValue("tools/call"),
      "Mcp-Name": "create_invoice",
      "x-mcp-header": "trace-abc_123",
    },
    rpcBody,
  );
  assert.equal(okRes.valid, true);

  // Base64-encoded OWS around Mcp-Name fails exact match -> -32020
  const owsB64Res = validateMcpRoutingHeaders(
    {
      "Mcp-Name": encodeMcpHeaderValue(" create_invoice "),
    },
    rpcBody,
  );
  assert.equal(owsB64Res.valid, false);
  assert.equal(owsB64Res.error?.code, HEADER_MISMATCH_ERROR_CODE);
  assert.equal(owsB64Res.error?.message, "HeaderMismatch");

  // Unencoded internal whitespace in x-mcp-header -> -32020
  const badCustomRes = validateMcpRoutingHeaders(
    {
      "x-mcp-header": "bad value with space",
    },
    rpcBody,
  );
  assert.equal(badCustomRes.valid, false);
  assert.equal(badCustomRes.error?.code, HEADER_MISMATCH_ERROR_CODE);

  // Repeated header array must validate ALL elements, not only the first
  const badArrayRes = validateMcpRoutingHeaders(
    {
      "x-mcp-header": ["valid-token", "invalid space value"],
    },
    rpcBody,
  );
  assert.equal(badArrayRes.valid, false);
  assert.equal(badArrayRes.error?.code, HEADER_MISMATCH_ERROR_CODE);

  // Base64-encoded OWS on Mcp-Name rejected even when body has no params.name
  const badNoToolRes = validateMcpRoutingHeaders(
    {
      "Mcp-Name": encodeMcpHeaderValue(" list_tools "),
    },
    { jsonrpc: "2.0", id: 2, method: "tools/list", params: {} },
  );
  assert.equal(badNoToolRes.valid, false);
  assert.equal(badNoToolRes.error?.code, HEADER_MISMATCH_ERROR_CODE);
});

test("SEP-2567 forbids Mcp-Session-Id in 2026-07-28 validation and live replay server", async () => {
  const exWithSession = {
    type: "exchange",
    id: "ex-0001",
    seq: 1,
    timestamp: "2026-12-08T00:00:00.000Z",
    transport: "streamable-http",
    protocolProfile: "2026-07-28",
    direction: "client->server",
    method: "server/discover",
    headers: { "Mcp-Session-Id": "illegal-session" },
    estimatedTokens: 10,
    latencyMs: 1,
  };
  const issues = validateExchangeProtocol(exWithSession);
  assert.ok(issues.some((i) => i.code === "sep-2567-session-header-forbidden"));

  const cassette = {
    header: createCassetteHeader({ protocolProfile: "2026-07-28" }),
    exchanges: [
      {
        type: "exchange",
        id: "ex-0001",
        seq: 1,
        timestamp: "2026-12-08T00:00:00.000Z",
        transport: "streamable-http",
        protocolProfile: "2026-07-28",
        direction: "client->server",
        method: "server/discover",
        status: 200,
        response: {
          jsonrpc: "2.0",
          id: 1,
          result: { protocolVersion: "2026-07-28", capabilities: { tools: {} } },
        },
        estimatedTokens: 20,
        latencyMs: 1,
      },
    ],
  };

  const replay = await startHttpReplayServer({ cassette, protocolProfile: "2026-07-28" });
  try {
    const rejected = await fetch(`${replay.url}/mcp`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "mcp-session-id": "should-fail",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "server/discover", params: {} }),
    });
    assert.equal(rejected.status, 400);
    const body = await rejected.json();
    assert.match(body.error.message, /SEP-2567/);

    // Without Mcp-Session-Id, server/discover succeeds cleanly with no Mcp-Session-Id returned
    const accepted = await fetch(`${replay.url}/mcp`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 2,
        method: "server/discover",
        params: {
          _meta: {
            [META_PROTOCOL_VERSION]: "2026-07-28",
            [META_CLIENT_CAPABILITIES]: { sampling: {} },
          },
        },
      }),
    });
    assert.equal(accepted.status, 200);
    assert.equal(accepted.headers.get("mcp-session-id"), null);
    const okJson = await accepted.json();
    assert.equal(okJson.id, 2);
    assert.equal(okJson.result.protocolVersion, "2026-07-28");
  } finally {
    await replay.close();
  }
});

test("SEP-2575 subscriptions/listen POST SSE stream cancels subscription on client stream close", async () => {
  const cassette = {
    header: createCassetteHeader({ protocolProfile: "2026-07-28" }),
    exchanges: [
      {
        type: "exchange",
        id: "ex-0001",
        seq: 1,
        timestamp: "2026-12-08T00:00:00.000Z",
        transport: "streamable-http",
        protocolProfile: "2026-07-28",
        direction: "client->server",
        method: "subscriptions/listen",
        status: 200,
        sseFrames: [
          {
            id: "sub-evt-1",
            event: "message",
            data: JSON.stringify({
              jsonrpc: "2.0",
              method: "notifications/resources/updated",
              params: { uri: "mcp://docs/spec" },
            }),
          },
        ],
        estimatedTokens: 25,
        latencyMs: 2,
      },
    ],
  };

  let cancelledSubId = null;
  let resolveCancelled;
  const cancelledPromise = new Promise((r) => {
    resolveCancelled = r;
  });

  const replay = await startHttpReplayServer({
    cassette,
    protocolProfile: "2026-07-28",
    onSubscriptionCancel: (subId) => {
      cancelledSubId = subId;
      resolveCancelled();
    },
  });

  try {
    const ac = new AbortController();
    const res = await fetch(`${replay.url}/mcp`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        accept: "text/event-stream",
        "Mcp-Method": encodeMcpHeaderValue("subscriptions/listen"),
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 7,
        method: "subscriptions/listen",
        params: { uri: "mcp://docs/spec" },
      }),
      signal: ac.signal,
    });

    assert.equal(res.status, 200);
    const reader = res.body.getReader();
    const firstChunk = await reader.read();
    const text = new TextDecoder().decode(firstChunk.value);
    assert.match(text, /notifications\/resources\/updated/);

    // Close/abort stream to trigger SEP-2575 stream-close subscription cancellation
    ac.abort();
    await reader.cancel().catch(() => {});

    await Promise.race([
      cancelledPromise,
      new Promise((_, rej) => setTimeout(() => rej(new Error("Timed out waiting for subscription cancel")), 2000)),
    ]);

    assert.equal(cancelledSubId, "sub-1");
    assert.equal(replay.getChaosReport().subscriptionsCancelled, 1);
  } finally {
    await replay.close();
  }
});

test("SEP-2322 (MRTR resultType) and SEP-2549 (ttlMs & cacheScope) validation", () => {
  const validExchange = {
    type: "exchange",
    id: "ex-0001",
    seq: 1,
    timestamp: "2026-12-08T00:00:00.000Z",
    transport: "streamable-http",
    protocolProfile: "2026-07-28",
    direction: "client->server",
    method: "tools/call",
    toolName: "approve_expense",
    request: {
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: {
        name: "approve_expense",
        _meta: {
          [META_PROTOCOL_VERSION]: "2026-07-28",
          [META_CLIENT_CAPABILITIES]: { elicitation: {} },
        },
      },
    },
    response: {
      jsonrpc: "2.0",
      id: 1,
      result: {
        resultType: "input_required",
        ttlMs: 30000,
        cacheScope: "client",
        content: [{ type: "text", text: "Provide manager code" }],
      },
    },
    estimatedTokens: 30,
    latencyMs: 3,
  };
  assert.deepEqual(validateExchangeProtocol(validExchange), []);

  const invalidExchange = {
    ...validExchange,
    id: "ex-0002",
    response: {
      jsonrpc: "2.0",
      id: 2,
      result: {
        resultType: "invalid_state",
        ttlMs: -5,
        cacheScope: "mars",
      },
    },
  };
  const issues = validateExchangeProtocol(invalidExchange);
  const codes = issues.map((i) => i.code);
  assert.ok(codes.includes("sep-2322-invalid-result-type"));
  assert.ok(codes.includes("sep-2549-invalid-ttl"));
  assert.ok(codes.includes("sep-2549-invalid-cache-scope"));

  // Also validate SEP-2322 & SEP-2549 when delivered only in SSE frames
  const sseOnlyInvalid = {
    ...validExchange,
    id: "ex-0003",
    response: undefined,
    sseFrames: [
      {
        id: "1",
        data: JSON.stringify({
          jsonrpc: "2.0",
          id: 3,
          result: { resultType: "bad_type", ttlMs: -1, cacheScope: "invalid" },
        }),
      },
    ],
  };
  const sseCodes = validateExchangeProtocol(sseOnlyInvalid).map((i) => i.code);
  assert.ok(sseCodes.includes("sep-2322-invalid-result-type"));
  assert.ok(sseCodes.includes("sep-2549-invalid-ttl"));
  assert.ok(sseCodes.includes("sep-2549-invalid-cache-scope"));
});

test("2025-11-25 validation warns when initialize response lacks Mcp-Session-Id", () => {
  const ex = {
    type: "exchange",
    id: "ex-0001",
    seq: 1,
    timestamp: "2026-12-08T00:00:00.000Z",
    transport: "streamable-http",
    protocolProfile: "2025-11-25",
    direction: "client->server",
    method: "initialize",
    status: 200,
    responseHeaders: { "content-type": "application/json" },
    estimatedTokens: 15,
    latencyMs: 2,
  };
  const issues = validateExchangeProtocol(ex);
  assert.equal(issues.length, 1);
  assert.equal(issues[0].severity, "warning");
  assert.equal(issues[0].code, "mcp-2025-missing-session-id");
});

test("SEP-2575 subscriptions/listen through HTTP recorder proxy cancels upstream stream on client close", async () => {
  const dir = mkdtempSync(join(tmpdir(), "mcp-replay-sub-proxy-"));
  const outFile = join(dir, "sub.mcpreplay.jsonl");
  let upstreamCancelled = false;
  let resolveUpCancel;
  const upCancelPromise = new Promise((r) => {
    resolveUpCancel = r;
  });

  const upstream = createServer((req, res) => {
    req.resume();
    req.on("end", () => {
      res.writeHead(200, {
        "content-type": "text/event-stream",
        "cache-control": "no-cache",
      });
      res.write(
        formatSseFrame({
          id: "live-1",
          event: "message",
          data: JSON.stringify({
            jsonrpc: "2.0",
            method: "notifications/resources/updated",
            params: { uri: "mcp://live/feed" },
          }),
        }),
      );
      res.on("close", () => {
        if (!res.writableFinished) {
          upstreamCancelled = true;
          resolveUpCancel();
        }
      });
    });
  });

  await new Promise((r) => upstream.listen(0, "127.0.0.1", r));
  const upPort = upstream.address().port;

  try {
    const proxy = await startHttpRecorderProxy({
      targetUrl: `http://127.0.0.1:${upPort}/mcp`,
      outFile,
      protocolProfile: "2026-07-28",
    });

    const ac = new AbortController();
    const res = await fetch(`${proxy.url}/mcp`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        accept: "text/event-stream",
        "Mcp-Method": encodeMcpHeaderValue("subscriptions/listen"),
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "subscriptions/listen",
        params: { uri: "mcp://live/feed" },
      }),
      signal: ac.signal,
    });

    const reader = res.body.getReader();
    const chunk = await reader.read();
    assert.match(new TextDecoder().decode(chunk.value), /mcp:\/\/live\/feed/);

    ac.abort();
    await reader.cancel().catch(() => {});

    await Promise.race([
      upCancelPromise,
      new Promise((_, rej) => setTimeout(() => rej(new Error("Upstream close timeout")), 2000)),
    ]);

    const cassette = await proxy.close();
    assert.equal(upstreamCancelled, true);
    assert.equal(proxy.getChaosReport().subscriptionsCancelled, 1);
    assert.equal(cassette.exchanges[0].meta.cancelledByClient, true);
  } finally {
    upstream.closeAllConnections();
    await new Promise((r) => upstream.close(r));
    rmSync(dir, { recursive: true, force: true });
  }
});

test("SEP-2243 proxy ows-header fault mutates forwarded headers so live 2026-07-28 upstream returns -32020", async () => {
  const dir = mkdtempSync(join(tmpdir(), "mcp-replay-ows-proxy-"));
  const outFile = join(dir, "ows.mcpreplay.jsonl");

  const upstream = createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const body = JSON.parse(Buffer.concat(chunks).toString("utf8"));
      const check = validateMcpRoutingHeaders(req.headers, body);
      if (!check.valid) {
        res.writeHead(400, { "content-type": "application/json" });
        res.end(JSON.stringify({ jsonrpc: "2.0", id: body.id, error: check.error }));
        return;
      }
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ jsonrpc: "2.0", id: body.id, result: { ok: true } }));
    });
  });

  await new Promise((r) => upstream.listen(0, "127.0.0.1", r));
  const upPort = upstream.address().port;

  try {
    const proxy = await startHttpRecorderProxy({
      targetUrl: `http://127.0.0.1:${upPort}/mcp`,
      outFile,
      protocolProfile: "2026-07-28",
      faults: [parseFaultSpec("ows-header")],
    });

    const res = await fetch(`${proxy.url}/mcp`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "Mcp-Method": encodeMcpHeaderValue("tools/call"),
        "Mcp-Name": "sync_orders",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "sync_orders", arguments: {} },
      }),
    });

    assert.equal(res.status, 400);
    const body = await res.json();
    assert.equal(body.error.code, HEADER_MISMATCH_ERROR_CODE);
    assert.equal(body.error.message, "HeaderMismatch");
    await proxy.close();
  } finally {
    upstream.closeAllConnections();
    await new Promise((r) => upstream.close(r));
    rmSync(dir, { recursive: true, force: true });
  }
});
