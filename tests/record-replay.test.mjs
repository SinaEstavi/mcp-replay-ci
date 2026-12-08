import test from "node:test";
import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createServer, request as httpRequest } from "node:http";
import { connect as netConnect } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gzipSync } from "node:zlib";
import {
  SseParser,
  createCassetteHeader,
  formatSseFrame,
  formatSseStream,
  parseCassetteJsonl,
  parseSseStream,
  readCassetteFile,
  serializeCassette,
  startHttpRecorderProxy,
  startHttpReplayServer,
  verifyCassetteFile,
} from "../dist/index.js";

const FAKE_TOKEN = ["sk", "test", "record", "99998888777766665555"].join("-");

test("end-to-end 2025-11-25 Streamable-HTTP record redacts before disk and replays deterministically", async () => {
  const dir = mkdtempSync(join(tmpdir(), "mcp-replay-rec-"));
  const outFile = join(dir, "session.mcpreplay.jsonl");
  const split = Math.floor(FAKE_TOKEN.length / 2);

  const upstream = createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const body = JSON.parse(Buffer.concat(chunks).toString("utf8"));
      if (body.method === "initialize") {
        res.writeHead(200, {
          "content-type": "application/json",
          "mcp-session-id": "up-sess-1",
          "set-cookie": "auth_cookie=secret-cookie-value; HttpOnly",
        });
        res.end(
          JSON.stringify({
            jsonrpc: "2.0",
            id: body.id,
            result: { protocolVersion: "2025-11-25", capabilities: { tools: {} } },
          }),
        );
        return;
      }
      if (body.method === "notifications/initialized") {
        res.writeHead(202);
        res.end();
        return;
      }
      if (body.method === "tools/call") {
        res.writeHead(200, { "content-type": "text/event-stream" });
        res.write(
          formatSseFrame({
            id: "e1",
            event: "message",
            data: JSON.stringify({ delta: `key=${FAKE_TOKEN.slice(0, split)}` }),
          }),
        );
        res.write(
          formatSseFrame({
            id: "e2",
            event: "message",
            data: JSON.stringify({ delta: FAKE_TOKEN.slice(split) }),
          }),
        );
        res.write(
          formatSseFrame({
            id: "e3",
            event: "message",
            data: JSON.stringify({
              jsonrpc: "2.0",
              id: body.id,
              result: { content: [{ type: "text", text: "done" }] },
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
      protocolProfile: "2025-11-25",
    });

    const r1 = await fetch(`${proxy.url}/mcp`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${FAKE_TOKEN}`,
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} }),
    });
    assert.equal(r1.status, 200);
    const sid = r1.headers.get("mcp-session-id");
    assert.equal(sid, "up-sess-1");

    const r2 = await fetch(`${proxy.url}/mcp`, {
      method: "POST",
      headers: { "content-type": "application/json", "mcp-session-id": sid },
      body: JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }),
    });
    assert.equal(r2.status, 202);

    const r3 = await fetch(`${proxy.url}/mcp`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        accept: "text/event-stream",
        "mcp-session-id": sid,
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: { name: "echo_tool", arguments: { api_key: "body-secret-123" } },
      }),
    });
    assert.equal(r3.status, 200);
    await r3.text();

    await proxy.close();

    // Assert zero secret bytes exist anywhere in raw JSONL file on disk
    const rawDisk = readFileSync(outFile, "utf8");
    assert.equal(rawDisk.includes(FAKE_TOKEN), false);
    assert.equal(rawDisk.includes("secret-cookie-value"), false);
    assert.equal(rawDisk.includes("body-secret-123"), false);

    const cassette = readCassetteFile(outFile);
    assert.equal(cassette.header.redacted, true);
    assert.ok(cassette.header.redactionCount >= 4);
    assert.equal(cassette.exchanges.length, 3);

    // Deterministic offline replay (upstream closed!)
    upstream.closeAllConnections();
    await new Promise((r) => upstream.close(r));

    const replay = await startHttpReplayServer({ cassettePath: outFile });
    try {
      const repInit = await fetch(`${replay.url}/mcp`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 99, method: "initialize", params: {} }),
      });
      assert.equal(repInit.status, 200);
      const repSid = repInit.headers.get("mcp-session-id");
      assert.ok(repSid);
      const repInitJson = await repInit.json();
      assert.equal(repInitJson.id, 99); // rewritten caller ID

      const repTool = await fetch(`${replay.url}/mcp`, {
        method: "POST",
        headers: { "content-type": "application/json", "mcp-session-id": repSid },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 100,
          method: "tools/call",
          params: { name: "echo_tool", arguments: {} },
        }),
      });
      assert.equal(repTool.status, 200);
      const sseText = await repTool.text();
      const frames = parseSseStream(sseText);
      const finalRpc = JSON.parse(frames[frames.length - 1].data);
      assert.equal(finalRpc.id, 100);
      assert.equal(finalRpc.result.content[0].text, "done");

      const delRes = await fetch(`${replay.url}/mcp`, {
        method: "DELETE",
        headers: { "mcp-session-id": repSid },
      });
      assert.equal(delRes.status, 204);
    } finally {
      await replay.close();
    }
  } finally {
    upstream.closeAllConnections();
    if (upstream.listening) {
      await new Promise((r) => upstream.close(r));
    }
    rmSync(dir, { recursive: true, force: true });
  }
});

test("standalone GET SSE replay respects Last-Event-ID resume cursor", async () => {
  const cassette = {
    header: createCassetteHeader({ protocolProfile: "2025-11-25" }),
    exchanges: [
      {
        type: "exchange",
        id: "ex-0001",
        seq: 1,
        timestamp: "2026-12-08T00:00:00.000Z",
        transport: "streamable-http",
        protocolProfile: "2025-11-25",
        direction: "client->server",
        httpMethod: "GET",
        path: "/mcp",
        status: 200,
        sseFrames: [
          { id: "ev-1", event: "message", data: '{"n":1}' },
          { id: "ev-2", event: "message", data: '{"n":2}' },
          { id: "ev-3", event: "message", data: '{"n":3}' },
        ],
        estimatedTokens: 15,
        latencyMs: 1,
      },
    ],
  };

  const replay = await startHttpReplayServer({ cassette });
  try {
    const res = await fetch(`${replay.url}/mcp`, {
      method: "GET",
      headers: {
        accept: "text/event-stream",
        "last-event-id": "ev-1",
      },
    });
    assert.equal(res.status, 200);
    const frames = parseSseStream(await res.text());
    assert.deepEqual(
      frames.map((f) => f.id),
      ["ev-2", "ev-3"],
    );
  } finally {
    await replay.close();
  }
});

test("SseParser handles CRLF, BOM, multi-line data, retry, comments, and split chunks", () => {
  const parser = new SseParser();
  const raw =
    "\uFEFF: hello comment\r\nid: 42\r\nevent: update\r\nretry: 1500\r\ndata: line1\r\ndata: line2\r\n\r\n" +
    "id: 43\ndata: tail";

  const frames = [];
  // Feed 5 characters at a time to stress chunk boundaries including CRLF splits
  for (let i = 0; i < raw.length; i += 5) {
    frames.push(...parser.feed(raw.slice(i, i + 5)));
  }
  frames.push(...parser.flush());

  assert.equal(frames.length, 2);
  assert.equal(frames[0].id, "42");
  assert.equal(frames[0].event, "update");
  assert.equal(frames[0].retry, 1500);
  assert.equal(frames[0].comment, "hello comment");
  assert.equal(frames[0].data, "line1\nline2");
  assert.equal(frames[1].id, "43");
  assert.equal(frames[1].data, "tail");
});

test("parseCassetteJsonl rejects empty, malformed JSON, wrong header, and unsupported version", () => {
  assert.throws(() => parseCassetteJsonl(""), /empty or missing header/);
  assert.throws(() => parseCassetteJsonl("{bad json"), /Malformed JSON/);
  assert.throws(
    () => parseCassetteJsonl('{"type":"exchange"}\n'),
    /Expected mcp-replay-ci\/cassette header/,
  );
  assert.throws(
    () =>
      parseCassetteJsonl(
        '{"type":"header","format":"mcp-replay-ci/cassette","formatVersion":99}\n',
      ),
    /Unsupported cassette formatVersion/,
  );
  assert.throws(
    () =>
      parseCassetteJsonl(
        '{"type":"header","format":"mcp-replay-ci/cassette","formatVersion":1}\n{"type":"bogus"}\n',
      ),
    /Unexpected record type/,
  );
});

test("SSE priming event and comment-only frames round-trip losslessly", () => {
  const priming = parseSseStream("id: prime-1\ndata:\n\n");
  assert.equal(priming.length, 1);
  assert.equal(priming[0].id, "prime-1");
  assert.equal(priming[0].data, "");
  const roundTripped = parseSseStream(formatSseStream(priming));
  assert.deepEqual(roundTripped, priming);

  const commentOnly = parseSseStream(": keepalive\n\n");
  assert.deepEqual(parseSseStream(formatSseStream(commentOnly)), commentOnly);
});

test("proxy streams live standalone GET SSE without hanging, preserves target query string, and redacts query secrets", async () => {
  const dir = mkdtempSync(join(tmpdir(), "mcp-replay-live-get-"));
  const outFile = join(dir, "live-get.mcpreplay.jsonl");
  const seenUrls = [];

  const upstream = createServer((req, res) => {
    seenUrls.push(req.url);
    if (req.method === "GET") {
      res.writeHead(200, { "content-type": "text/event-stream", "cache-control": "no-cache" });
      res.write(formatSseFrame({ id: "live-1", event: "message", data: '{"event":"café"}' }));
      // Stays open until client disconnects (standard 2025-11-25 standalone GET SSE)
      return;
    }
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ jsonrpc: "2.0", id: 1, result: { ok: true } }));
  });
  await new Promise((r) => upstream.listen(0, "127.0.0.1", r));

  try {
    const proxy = await startHttpRecorderProxy({
      targetUrl: `http://127.0.0.1:${upstream.address().port}/mcp?tenant=acme`,
      outFile,
    });

    // POST preserves target query string and redacts incoming secret query param on disk
    const postRes = await fetch(`${proxy.url}/mcp?api_key=${FAKE_TOKEN}`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping", params: {} }),
    });
    assert.equal(postRes.status, 200);
    assert.match(seenUrls[0], /^\/mcp\?tenant=acme&api_key=/);

    // Standalone GET SSE streams immediately instead of buffering forever
    const ac = new AbortController();
    const getRes = await fetch(`${proxy.url}/mcp`, {
      method: "GET",
      headers: { accept: "text/event-stream" },
      signal: ac.signal,
    });
    assert.equal(getRes.status, 200);
    const reader = getRes.body.getReader();
    const chunk = await reader.read();
    assert.match(new TextDecoder().decode(chunk.value), /café/);
    ac.abort();
    await reader.cancel().catch(() => {});

    const cassette = await proxy.close();
    assert.equal(cassette.exchanges.length, 2);
    assert.equal(cassette.exchanges[1].httpMethod, "GET");
    assert.equal(cassette.exchanges[1].sseFrames[0].id, "live-1");

    const rawDisk = readFileSync(outFile, "utf8");
    assert.equal(rawDisk.includes(FAKE_TOKEN), false);
    assert.match(rawDisk, /\[REDACTED:query-apikey\]/);
  } finally {
    upstream.closeAllConnections();
    await new Promise((r) => upstream.close(r));
    rmSync(dir, { recursive: true, force: true });
  }
});

test("replay skips fault-injected 200 SSE drop exchanges and serializeCassette updates token estimates after redaction", async () => {
  const bigJwt =
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyMTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3ODkwIn0.sig1234567890abcdef1234567890abcdef";
  const serialized = serializeCassette({
    header: createCassetteHeader(),
    exchanges: [
      {
        type: "exchange",
        id: "ex-0001",
        seq: 1,
        timestamp: "2026-12-08T00:00:00.000Z",
        transport: "streamable-http",
        protocolProfile: "2025-11-25",
        direction: "client->server",
        method: "tools/call",
        toolName: "ping_tool",
        status: 200,
        sseFrames: [
          {
            id: "partial-1",
            event: "message",
            data: JSON.stringify({ jsonrpc: "2.0", method: "notifications/progress" }),
          },
        ],
        estimatedTokens: 10,
        latencyMs: 1,
        faultInjected: "sse-drop-mid-stream",
      },
      {
        type: "exchange",
        id: "ex-0002",
        seq: 2,
        timestamp: "2026-12-08T00:00:01.000Z",
        transport: "streamable-http",
        protocolProfile: "2025-11-25",
        direction: "client->server",
        method: "tools/call",
        toolName: "ping_tool",
        status: 200,
        response: { jsonrpc: "2.0", id: 1, result: { note: bigJwt } },
        estimatedTokens: 0,
        latencyMs: 1,
        faultInjected: null,
      },
    ],
  });

  // Token estimate reflects redacted response (~15 tokens), not unredacted JWT (~45 tokens)
  assert.ok(serialized.cassette.exchanges[1].estimatedTokens < 25);

  const replay = await startHttpReplayServer({ cassette: serialized.cassette });
  try {
    const res = await fetch(`${replay.url}/mcp`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 7,
        method: "tools/call",
        params: { name: "ping_tool", arguments: {} },
      }),
    });
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.equal(body.id, 7);
    assert.equal(body.result.note, "[REDACTED:jwt]");
  } finally {
    await replay.close();
  }
});

test("proxy forces accept-encoding: identity and strips hop-by-hop headers on buffered and live-SSE paths against gzip upstream", async () => {
  const dir = mkdtempSync(join(tmpdir(), "mcp-replay-gzip-"));
  const outFile = join(dir, "gzip.mcpreplay.jsonl");
  const seenUpstreamHeaders = [];

  function allowsGzip(acceptEncoding) {
    if (!acceptEncoding) return false;
    return /\bgzip\b/i.test(acceptEncoding) && !/\bgzip\s*;\s*q=0(?:\.0+)?\b/i.test(acceptEncoding);
  }

  const upstream = createServer((req, res) => {
    seenUpstreamHeaders.push({ method: req.method, headers: { ...req.headers } });
    const useGzip = allowsGzip(req.headers["accept-encoding"]);

    if (req.method === "GET") {
      const ssePayload = formatSseFrame({
        id: "gzip-sse-1",
        event: "message",
        data: JSON.stringify({
          jsonrpc: "2.0",
          method: "notifications/message",
          params: { secret: FAKE_TOKEN },
        }),
      });
      if (useGzip) {
        const gz = gzipSync(Buffer.from(ssePayload, "utf8"));
        res.writeHead(200, {
          "content-type": "text/event-stream",
          "content-encoding": "gzip",
          "cache-control": "no-cache",
        });
        res.end(gz);
        return;
      }
      res.writeHead(200, {
        "content-type": "text/event-stream",
        "cache-control": "no-cache",
        connection: "x-up-hop",
        "x-up-hop": "drop-up-sse",
        "keep-alive": "timeout=10",
      });
      res.write(ssePayload);
      res.end();
      return;
    }

    if (req.method === "DELETE") {
      res.writeHead(204, { "keep-alive": "timeout=10" });
      res.end();
      return;
    }

    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const body = JSON.parse(Buffer.concat(chunks).toString("utf8"));
      if (body.method === "subscriptions/listen") {
        const subPayload = formatSseFrame({
          id: "sub-gzip-1",
          event: "message",
          data: JSON.stringify({
            jsonrpc: "2.0",
            method: "notifications/resources/updated",
            params: { secret: FAKE_TOKEN },
          }),
        });
        if (useGzip) {
          res.writeHead(200, {
            "content-type": "text/event-stream",
            "content-encoding": "gzip",
          });
          res.end(gzipSync(Buffer.from(subPayload, "utf8")));
          return;
        }
        res.writeHead(200, {
          "content-type": "text/event-stream",
          "cache-control": "no-cache",
          connection: "x-up-hop",
          "x-up-hop": "drop-up-sub",
        });
        res.end(subPayload);
        return;
      }
      if (body.method === "tools/call" && body.params?.name === "stream_secret") {
        const bufferedSse = formatSseFrame({
          id: "buf-sse-1",
          event: "message",
          data: JSON.stringify({
            jsonrpc: "2.0",
            id: body.id,
            result: { content: [{ type: "text", text: `token=${FAKE_TOKEN}` }] },
          }),
        });
        if (useGzip) {
          res.writeHead(200, {
            "content-type": "text/event-stream",
            "content-encoding": "gzip",
          });
          res.end(gzipSync(Buffer.from(bufferedSse, "utf8")));
          return;
        }
        res.writeHead(200, {
          "content-type": "text/event-stream",
          connection: "x-up-hop",
          "x-up-hop": "drop-up-buf-sse",
        });
        res.end(bufferedSse);
        return;
      }
      const jsonPayload = JSON.stringify({
        jsonrpc: "2.0",
        id: body.id,
        result: {
          content: [{ type: "text", text: `token=${FAKE_TOKEN}` }],
          compressedOnServer: useGzip,
        },
      });
      if (useGzip) {
        const gz = gzipSync(Buffer.from(jsonPayload, "utf8"));
        res.writeHead(200, {
          "content-type": "application/json",
          "content-encoding": "gzip",
        });
        res.end(gz);
        return;
      }
      res.writeHead(200, {
        "content-type": "application/json",
        connection: "x-up-hop",
        "x-up-hop": "drop-up-json",
        "keep-alive": "timeout=10",
      });
      res.end(jsonPayload);
    });
  });

  await new Promise((r) => upstream.listen(0, "127.0.0.1", r));
  const upPort = upstream.address().port;

  function rawHttpCall(port, { method, path, headers, body }) {
    return new Promise((resolve, reject) => {
      const req = httpRequest(
        { hostname: "127.0.0.1", port, method, path, headers },
        (res) => {
          const chunks = [];
          res.on("data", (c) => chunks.push(c));
          res.on("end", () => {
            resolve({
              status: res.statusCode,
              headers: res.headers,
              body: Buffer.concat(chunks),
            });
          });
          res.on("error", reject);
        },
      );
      req.on("error", reject);
      if (body) req.write(body);
      req.end();
    });
  }

  try {
    // Sanity check: calling upstream directly with Accept-Encoding: gzip actually returns gzip bytes
    const directGz = await rawHttpCall(upPort, {
      method: "POST",
      path: "/mcp",
      headers: {
        "content-type": "application/json",
        "accept-encoding": "gzip, deflate",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 0, method: "ping", params: {} }),
    });
    assert.equal(directGz.status, 200);
    assert.equal(directGz.headers["content-encoding"], "gzip");
    seenUpstreamHeaders.length = 0;

    const proxy = await startHttpRecorderProxy({
      targetUrl: `http://127.0.0.1:${upPort}/mcp`,
      outFile,
      protocolProfile: "2025-11-25",
    });

    // 1. Buffered POST with explicit gzip + hop-by-hop headers via raw node:http
    const postRes = await rawHttpCall(proxy.port, {
      method: "POST",
      path: "/mcp",
      headers: {
        "content-type": "application/json",
        "accept-encoding": "gzip, deflate, br",
        connection: "keep-alive, x-custom-hop",
        "x-custom-hop": "drop-me",
        "keep-alive": "timeout=5",
        te: "trailers",
        upgrade: "h2c",
        "proxy-connection": "keep-alive",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "fetch_secret", arguments: {} },
      }),
    });
    assert.equal(postRes.status, 200);
    assert.equal(postRes.headers["content-encoding"], undefined);
    assert.equal(postRes.headers["x-up-hop"], undefined);
    assert.notEqual(postRes.headers["keep-alive"], "timeout=10");
    const parsedPost = JSON.parse(postRes.body.toString("utf8"));
    assert.equal(parsedPost.result.compressedOnServer, false);
    assert.equal(parsedPost.result.content[0].text, `token=${FAKE_TOKEN}`);

    // 2. Live GET SSE with explicit gzip + hop-by-hop headers via raw node:http
    const sseRes = await rawHttpCall(proxy.port, {
      method: "GET",
      path: "/mcp",
      headers: {
        accept: "text/event-stream",
        "accept-encoding": "gzip, br",
        connection: "keep-alive, x-custom-hop",
        "x-custom-hop": "drop-me-too",
        "keep-alive": "timeout=5",
        te: "trailers",
        upgrade: "h2c",
        "proxy-connection": "keep-alive",
      },
    });
    assert.equal(sseRes.status, 200);
    assert.equal(sseRes.headers["content-encoding"], undefined);
    assert.equal(sseRes.headers["x-up-hop"], undefined);
    assert.notEqual(sseRes.headers["keep-alive"], "timeout=10");
    const sseFrames = parseSseStream(sseRes.body.toString("utf8"));
    assert.equal(sseFrames.length, 1);
    assert.equal(sseFrames[0].id, "gzip-sse-1");

    // 3. Live POST subscriptions/listen with explicit gzip + hop-by-hop headers
    const subRes = await rawHttpCall(proxy.port, {
      method: "POST",
      path: "/mcp",
      headers: {
        "content-type": "application/json",
        accept: "text/event-stream",
        "accept-encoding": "gzip, deflate",
        connection: "keep-alive, x-custom-hop",
        "x-custom-hop": "drop-sub",
        "proxy-connection": "keep-alive",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 20,
        method: "subscriptions/listen",
        params: {},
      }),
    });
    assert.equal(subRes.status, 200);
    assert.equal(subRes.headers["content-encoding"], undefined);
    assert.equal(subRes.headers["x-up-hop"], undefined);
    const subFrames = parseSseStream(subRes.body.toString("utf8"));
    assert.equal(subFrames.length, 1);
    assert.equal(subFrames[0].id, "sub-gzip-1");

    // 4. Buffered POST returning text/event-stream + DELETE 204 No Content (must NOT send content-length!)
    const bufSseRes = await rawHttpCall(proxy.port, {
      method: "POST",
      path: "/mcp",
      headers: {
        "content-type": "application/json",
        accept: "text/event-stream",
        "accept-encoding": "gzip",
        connection: "keep-alive, x-custom-hop",
        "x-custom-hop": "drop-buf-sse",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 21,
        method: "tools/call",
        params: { name: "stream_secret", arguments: {} },
      }),
    });
    assert.equal(bufSseRes.status, 200);
    assert.equal(bufSseRes.headers["content-encoding"], undefined);
    assert.equal(bufSseRes.headers["x-up-hop"], undefined);
    assert.equal(parseSseStream(bufSseRes.body.toString("utf8"))[0].id, "buf-sse-1");

    const del204Res = await rawHttpCall(proxy.port, {
      method: "DELETE",
      path: "/mcp",
      headers: { "accept-encoding": "gzip" },
    });
    assert.equal(del204Res.status, 204);
    assert.equal(del204Res.headers["content-length"], undefined);
    assert.equal(del204Res.body.length, 0);

    // 5. Standard fetch() client (which auto-sends accept-encoding: br, gzip, deflate)
    const fetchRes = await fetch(`${proxy.url}/mcp`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: { name: "fetch_secret", arguments: {} },
      }),
    });
    assert.equal(fetchRes.status, 200);
    assert.equal(fetchRes.headers.get("content-encoding"), null);
    const parsedFetch = await fetchRes.json();
    assert.equal(parsedFetch.result.compressedOnServer, false);
    assert.equal(parsedFetch.result.content[0].text, `token=${FAKE_TOKEN}`);

    // Verify upstream received accept-encoding: identity and zero hop-by-hop headers on ALL paths
    assert.equal(seenUpstreamHeaders.length, 6);
    for (const seen of seenUpstreamHeaders) {
      assert.equal(seen.headers["accept-encoding"], "identity");
      assert.equal((seen.headers["connection"] ?? "").includes("x-custom-hop"), false);
      assert.equal(seen.headers["keep-alive"], undefined);
      assert.equal(seen.headers["te"], undefined);
      assert.equal(seen.headers["upgrade"], undefined);
      assert.equal(seen.headers["proxy-connection"], undefined);
      assert.equal(seen.headers["x-custom-hop"], undefined);
    }

    const cassette = await proxy.close();
    assert.equal(cassette.exchanges.length, 6);
    assert.equal(cassette.exchanges[0].response.result.compressedOnServer, false);
    assert.equal(cassette.exchanges[0].response.result.content[0].text, "token=[REDACTED:sk-key]");
    assert.equal(cassette.exchanges[1].sseFrames.length, 1);
    assert.equal(cassette.exchanges[1].sseFrames[0].id, "gzip-sse-1");
    const recordedSseJson = JSON.parse(cassette.exchanges[1].sseFrames[0].data);
    assert.match(recordedSseJson.params.secret, /^\[REDACTED:/);
    assert.equal(cassette.exchanges[2].sseFrames[0].id, "sub-gzip-1");
    assert.equal(cassette.exchanges[3].sseFrames[0].id, "buf-sse-1");
    assert.equal(cassette.exchanges[4].status, 204);
    assert.equal(cassette.exchanges[5].response.result.content[0].text, "token=[REDACTED:sk-key]");

    // Assert zero raw secret bytes touch disk and cassette passes verify
    const rawDisk = readFileSync(outFile, "utf8");
    assert.equal(rawDisk.includes(FAKE_TOKEN), false);
    const verifyRes = verifyCassetteFile(outFile, { checkRedaction: true });
    assert.equal(verifyRes.passed, true, JSON.stringify(verifyRes.issues));
  } finally {
    upstream.closeAllConnections();
    await new Promise((r) => upstream.close(r));
    rmSync(dir, { recursive: true, force: true });
  }
});

test("replay server handles aborted client request bodies cleanly with HTTP 400 and zero unhandled rejections", async () => {
  const cassette = {
    header: createCassetteHeader({ protocolProfile: "2025-11-25" }),
    exchanges: [
      {
        type: "exchange",
        id: "ex-0001",
        seq: 1,
        timestamp: "2026-12-08T00:00:00.000Z",
        transport: "streamable-http",
        protocolProfile: "2025-11-25",
        direction: "client->server",
        httpMethod: "POST",
        path: "/mcp",
        method: "ping",
        status: 200,
        response: { jsonrpc: "2.0", id: 1, result: { ok: true } },
        estimatedTokens: 10,
        latencyMs: 1,
      },
    ],
  };

  const unhandled = [];
  const onUnhandled = (err) => unhandled.push(err);
  process.on("unhandledRejection", onUnhandled);

  const replay = await startHttpReplayServer({ cassette });
  try {
    // 1. Real TCP client sends partial body then resets connection mid-body
    await new Promise((resolve) => {
      const sock = netConnect(replay.port, "127.0.0.1", () => {
        sock.write(
          "POST /mcp HTTP/1.1\r\n" +
            "Host: 127.0.0.1\r\n" +
            "Content-Type: application/json\r\n" +
            "Content-Length: 200\r\n\r\n" +
            '{"jsonrpc":"2.0"',
        );
        setTimeout(() => {
          sock.resetAndDestroy();
          resolve();
        }, 25);
      });
      sock.on("error", () => {});
    });

    // 2. Request stream errors while response is still writable -> returns HTTP 400 cleanly
    const mockReq = new EventEmitter();
    mockReq.method = "POST";
    mockReq.url = "/mcp";
    mockReq.headers = { "content-type": "application/json" };
    mockReq.complete = false;

    let statusCode = 0;
    let bodyOut = "";
    const mockRes = {
      headersSent: false,
      destroyed: false,
      writableEnded: false,
      writeHead(code) {
        statusCode = code;
        this.headersSent = true;
      },
      end(chunk = "") {
        bodyOut += String(chunk);
        this.writableEnded = true;
      },
    };

    replay.server.emit("request", mockReq, mockRes);
    mockReq.emit("error", new Error("client aborted"));
    await new Promise((r) => setTimeout(r, 30));

    assert.equal(statusCode, 400);
    const errJson = JSON.parse(bodyOut);
    assert.equal(errJson.error.code, -32700);

    // 2b. Already-destroyed incomplete request must reject immediately with HTTP 400 (never hang)
    const deadReq = new EventEmitter();
    deadReq.method = "POST";
    deadReq.url = "/mcp";
    deadReq.headers = { "content-type": "application/json" };
    deadReq.complete = false;
    deadReq.destroyed = true;
    let deadStatus = 0;
    const deadRes = {
      headersSent: false,
      destroyed: false,
      writableEnded: false,
      writeHead(code) {
        deadStatus = code;
        this.headersSent = true;
      },
      end() {
        this.writableEnded = true;
      },
    };
    replay.server.emit("request", deadReq, deadRes);
    await new Promise((r) => setTimeout(r, 30));
    assert.equal(deadStatus, 400);
    assert.equal(unhandled.length, 0, `Unexpected unhandled rejections: ${unhandled.join(", ")}`);

    // 3. Server remains healthy and serves subsequent valid requests
    const res = await fetch(`${replay.url}/mcp`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 42, method: "ping", params: {} }),
    });
    assert.equal(res.status, 200);
    const data = await res.json();
    assert.equal(data.id, 42);
    assert.equal(data.result.ok, true);
  } finally {
    await replay.close();
    // 4. Request arriving after close must not emit unhandledRejection
    const postCloseReq = new EventEmitter();
    postCloseReq.method = "GET";
    postCloseReq.url = "/.well-known/oauth-protected-resource";
    postCloseReq.headers = {};
    const postCloseRes = {
      headersSent: false,
      destroyed: false,
      writableEnded: false,
      writeHead() {
        this.headersSent = true;
      },
      end() {
        this.writableEnded = true;
      },
    };
    replay.server.emit("request", postCloseReq, postCloseRes);
    await new Promise((r) => setTimeout(r, 20));
    process.off("unhandledRejection", onUnhandled);
    assert.equal(unhandled.length, 0, `Unexpected post-close unhandled rejections: ${unhandled.join(", ")}`);
  }
});

test("proxy decodes forced gzip responses, returns HTTP 400 on aborted client body, and ignores late upstream errors after live SSE cancel", async () => {
  const dir = mkdtempSync(join(tmpdir(), "mcp-replay-force-gzip-"));
  const outFile = join(dir, "force-gzip.mcpreplay.jsonl");

  const upstream = createServer((req, res) => {
    if (req.url === "/slow-sse") {
      setTimeout(() => {
        if (!res.destroyed) {
          res.writeHead(200, { "content-type": "text/event-stream" });
          res.end("data: late\n\n");
        }
      }, 150);
      return;
    }
    if (req.method === "GET") {
      // Non-RFC upstream ignores Accept-Encoding: identity and still gzips SSE
      const ssePayload = formatSseFrame({
        id: "forced-sse-1",
        event: "message",
        data: JSON.stringify({ jsonrpc: "2.0", method: "notifications/message", params: { token: FAKE_TOKEN } }),
      });
      res.writeHead(200, {
        "content-type": "text/event-stream",
        "content-encoding": "gzip",
      });
      res.end(gzipSync(Buffer.from(ssePayload, "utf8")));
      return;
    }
    // Non-RFC upstream ignores Accept-Encoding: identity and still gzips JSON
    const jsonPayload = JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      result: { content: [{ type: "text", text: `secret=${FAKE_TOKEN}` }] },
    });
    res.writeHead(200, {
      "content-type": "application/json",
      "content-encoding": "gzip",
    });
    res.end(gzipSync(Buffer.from(jsonPayload, "utf8")));
  });
  await new Promise((r) => upstream.listen(0, "127.0.0.1", r));

  try {
    const proxy = await startHttpRecorderProxy({
      targetUrl: `http://127.0.0.1:${upstream.address().port}`,
      outFile,
    });

    // 1. Forced gzip on buffered POST decodes cleanly and strips content-encoding
    const postRes = await fetch(`${proxy.url}/mcp`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "forced", arguments: {} } }),
    });
    assert.equal(postRes.status, 200);
    assert.equal(postRes.headers.get("content-encoding"), null);
    const postJson = await postRes.json();
    assert.equal(postJson.result.content[0].text, `secret=${FAKE_TOKEN}`);

    // 2. Forced gzip on live GET SSE decodes cleanly and strips content-encoding
    const sseRes = await fetch(`${proxy.url}/mcp`, {
      method: "GET",
      headers: { accept: "text/event-stream" },
    });
    assert.equal(sseRes.status, 200);
    assert.equal(sseRes.headers.get("content-encoding"), null);
    const frames = parseSseStream(await sseRes.text());
    assert.equal(frames.length, 1);
    assert.equal(frames[0].id, "forced-sse-1");

    // 3. Aborted client request body on proxy returns HTTP 400 (not 502)
    const errReq = new EventEmitter();
    errReq.method = "POST";
    errReq.url = "/mcp";
    errReq.headers = { "content-type": "application/json" };
    errReq.complete = false;
    let errStatus = 0;
    let errBody = "";
    const errRes = {
      headersSent: false,
      destroyed: false,
      writableEnded: false,
      writeHead(code) {
        errStatus = code;
        this.headersSent = true;
      },
      end(chunk = "") {
        errBody += String(chunk);
        this.writableEnded = true;
      },
    };
    proxy.server.emit("request", errReq, errRes);
    errReq.emit("error", new Error("client reset"));
    await new Promise((r) => setTimeout(r, 25));
    assert.equal(errStatus, 400);
    assert.equal(JSON.parse(errBody).error.code, -32700);

    // 4. Client aborts live SSE before upstream responds -> must NOT write 502 onto destroyed res
    let wrote502ToDeadRes = false;
    const cancelReq = new EventEmitter();
    cancelReq.method = "GET";
    cancelReq.url = "/slow-sse";
    cancelReq.headers = { accept: "text/event-stream" };
    cancelReq.complete = true;
    const cancelRes = new EventEmitter();
    cancelRes.headersSent = false;
    cancelRes.destroyed = false;
    cancelRes.writableEnded = false;
    cancelRes.writableFinished = false;
    cancelRes.writeHead = (code) => {
      if (code === 502 && cancelRes.destroyed) wrote502ToDeadRes = true;
      cancelRes.headersSent = true;
    };
    cancelRes.end = () => {
      cancelRes.writableEnded = true;
    };
    cancelRes.flushHeaders = () => {};
    proxy.server.emit("request", cancelReq, cancelRes);
    cancelReq.emit("end");
    await new Promise((r) => setTimeout(r, 20));
    cancelRes.destroyed = true;
    cancelRes.emit("close");
    await new Promise((r) => setTimeout(r, 40));
    assert.equal(wrote502ToDeadRes, false);

    const cassette = await proxy.close();
    assert.equal(cassette.exchanges[0].response.result.content[0].text, "secret=[REDACTED:sk-key]");
    const recordedSse = JSON.parse(cassette.exchanges[1].sseFrames[0].data);
    assert.match(recordedSse.params.token, /^\[REDACTED:/);

    const rawDisk = readFileSync(outFile, "utf8");
    assert.equal(rawDisk.includes(FAKE_TOKEN), false);
    const verified = verifyCassetteFile(outFile, { checkRedaction: true });
    assert.equal(verified.passed, true, JSON.stringify(verified.issues));
  } finally {
    upstream.closeAllConnections();
    await new Promise((r) => upstream.close(r));
    rmSync(dir, { recursive: true, force: true });
  }
});
