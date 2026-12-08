import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  createCassetteHeader,
  redactExchange,
  redactHeaders,
  redactJsonValue,
  redactSseFrames,
  scanCassetteForSecrets,
  writeCassetteFile,
} from "../dist/index.js";

// Build unmistakably synthetic fake fixtures dynamically so tests exercise live rules safely
const FAKE_SK = ["sk", "test", "demo", "11112222333344445555"].join("-");
const FAKE_GHP = ["ghp", "AaBbCcDdEeFfGgHhIiJjKkLlMmNnOoPp0123"].join("_");
const FAKE_GH_PAT = ["github", "pat", "11AAAAAA00000000000000_BBBBBBBBBBBBBBBBBBBB"].join("_");
const FAKE_GOOGLE = ["AIza", "SyDemoFakeKey000000000000000000000"].join("");
const FAKE_AWS = ["AKIA", "0000111122223333"].join("");
const FAKE_JWT = [
  Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url"),
  Buffer.from(JSON.stringify({ sub: "user-demo-1", scope: "mcp" })).toString("base64url"),
  "FakeSignatureSegment0123456789abcdef",
].join(".");
const FAKE_PEM = [
  "-----BEGIN PRIVATE KEY-----",
  "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDemoFakeKeyData",
  "-----END PRIVATE KEY-----",
].join("\n");

test("redactHeaders redacts sensitive headers while preserving MCP protocol headers", () => {
  const res = redactHeaders(
    {
      Authorization: `Bearer ${FAKE_SK}`,
      "Proxy-Authorization": "Basic ZGVtbzpzZWNyZXQ=",
      Cookie: "sid=abc123; theme=dark",
      "Set-Cookie": "sid=xyz987; HttpOnly; Secure",
      "X-Api-Key": "custom-secret-key-999",
      "X-Custom-Tenant-Secret": "tenant-secret-val",
      "Mcp-Session-Id": "sess-keep-me-123",
      "Mcp-Method": "tools/call",
      "Mcp-Name": "create_invoice",
      "x-mcp-header": `embedded-${FAKE_SK}`,
      "WWW-Authenticate": 'Bearer realm="mcp", resource_metadata="http://127.0.0.1/.well-known/oauth-protected-resource"',
    },
    { extraHeaders: ["X-Custom-Tenant-Secret"] },
  );

  assert.equal(res.value.Authorization, "Bearer [REDACTED:header-authorization]");
  assert.equal(res.value["Proxy-Authorization"], "Basic [REDACTED:header-proxy-authorization]");
  assert.equal(res.value.Cookie, "sid=[REDACTED:cookie]; theme=[REDACTED:cookie]");
  assert.equal(res.value["Set-Cookie"], "sid=[REDACTED:cookie]; HttpOnly; Secure");
  assert.equal(res.value["X-Api-Key"], "[REDACTED:header-x-api-key]");
  assert.equal(res.value["X-Custom-Tenant-Secret"], "[REDACTED:header-x-custom-tenant-secret]");
  // Protocol headers preserved for deterministic replay
  assert.equal(res.value["Mcp-Session-Id"], "sess-keep-me-123");
  assert.equal(res.value["Mcp-Method"], "tools/call");
  assert.equal(res.value["Mcp-Name"], "create_invoice");
  assert.match(res.value["WWW-Authenticate"], /resource_metadata=/);
  // Embedded secret inside safe protocol header still redacted
  assert.equal(res.value["x-mcp-header"], "embedded-[REDACTED:sk-key]");
  assert.ok(res.redactions >= 7);
});

test("redactJsonValue redacts secret patterns, sensitive keys, and high-entropy fields while keeping MCP protocol keys", () => {
  const payload = {
    jsonrpc: "2.0",
    id: 1,
    method: "tools/call",
    params: {
      name: "sync_repo",
      _meta: {
        progressToken: "prog-token-001",
        continuationToken: "cont-token-002",
      },
      arguments: {
        nextCursor: "cursor-page-2",
        password: "plain-password",
        api_key: "short-api-key",
        customAuthDigest: "a9X2kL8mQ4vP7zR1nW6bT3cY5jF0hD9e",
        notes: [
          `Bearer ${FAKE_JWT}`,
          `gh=${FAKE_GHP}`,
          `pat=${FAKE_GH_PAT}`,
          `g=${FAKE_GOOGLE}`,
          `aws=${FAKE_AWS}`,
          `db=postgres://admin:superpass@localhost:5432/app`,
          FAKE_PEM,
        ].join(" | "),
      },
    },
  };

  const res = redactJsonValue(payload);
  const serialized = JSON.stringify(res.value);

  assert.equal(res.value.params._meta.progressToken, "prog-token-001");
  assert.equal(res.value.params._meta.continuationToken, "cont-token-002");
  assert.equal(res.value.params.arguments.nextCursor, "cursor-page-2");
  assert.equal(res.value.params.arguments.password, "[REDACTED:field-password]");
  assert.equal(res.value.params.arguments.api_key, "[REDACTED:field-apikey]");
  assert.equal(res.value.params.arguments.customAuthDigest, "[REDACTED:high-entropy-field]");

  for (const secret of [FAKE_JWT, FAKE_GHP, FAKE_GH_PAT, FAKE_GOOGLE, FAKE_AWS, "superpass", "MIIEvQIBADAN"]) {
    assert.equal(serialized.includes(secret), false, `Leaked secret fragment: ${secret}`);
  }
});

test("redactSseFrames catches a secret split across consecutive JSON delta SSE frames while preserving valid JSON", () => {
  const half = Math.floor(FAKE_SK.length / 2);
  const part1 = FAKE_SK.slice(0, half);
  const part2 = FAKE_SK.slice(half);

  const frames = [
    {
      id: "1",
      event: "message",
      data: JSON.stringify({
        jsonrpc: "2.0",
        method: "notifications/message",
        params: { delta: `prefix ${part1}` },
      }),
    },
    {
      id: "2",
      event: "message",
      data: JSON.stringify({
        jsonrpc: "2.0",
        method: "notifications/message",
        params: { delta: `${part2} suffix` },
      }),
    },
  ];

  const res = redactSseFrames(frames);
  assert.ok(res.redactions >= 1);
  assert.ok(res.rulesTriggered.includes("sse-split-sk-key"));

  const f1 = JSON.parse(res.value[0].data);
  const f2 = JSON.parse(res.value[1].data);
  assert.equal(f1.params.delta, "prefix [REDACTED:sk-key]");
  assert.equal(f2.params.delta, " suffix");

  const combined = res.value.map((f) => f.data).join("");
  assert.equal(combined.includes(FAKE_SK), false);
  assert.equal(combined.includes(part2), false);
});

test("redactSseFrames catches a JWT split across three consecutive raw SSE data chunks", () => {
  const cut1 = Math.floor(FAKE_JWT.length / 3);
  const cut2 = Math.floor((FAKE_JWT.length * 2) / 3);

  const frames = [
    { id: "1", data: `auth=Bearer ${FAKE_JWT.slice(0, cut1)}` },
    { id: "2", data: FAKE_JWT.slice(cut1, cut2) },
    { id: "3", data: `${FAKE_JWT.slice(cut2)} end` },
  ];

  const res = redactSseFrames(frames);
  assert.ok(res.redactions >= 1);
  const joined = res.value.map((f) => f.data).join("");
  assert.equal(joined.includes(FAKE_JWT), false);
  assert.equal(joined.includes("FakeSignatureSegment"), false);
  assert.match(res.value[0].data, /\[REDACTED:/);
  assert.equal(res.value[2].data, " end");
});

test("redactSseFrames catches a multi-line PEM private key split across SSE frames", () => {
  const pemLines = FAKE_PEM.split("\n");
  const frames = pemLines.map((line, i) => ({
    id: String(i + 1),
    data: line,
  }));

  const res = redactSseFrames(frames);
  assert.ok(res.redactions >= 1);
  const joined = res.value.map((f) => f.data).join("\n");
  assert.equal(joined.includes("MIIEvQIBADAN"), false);
  assert.equal(joined.includes("BEGIN PRIVATE KEY"), false);
  assert.match(joined, /\[REDACTED:private-key\]/);
});

test("redactJsonValue still catches a second secret in a string containing an earlier redaction marker", () => {
  const input = {
    log: `first=[REDACTED:sk-key] second=${FAKE_SK}`,
  };
  const res = redactJsonValue(input);
  assert.equal(res.redactions, 1);
  assert.equal(res.value.log, "first=[REDACTED:sk-key] second=[REDACTED:sk-key]");
});

test("redactExchange is idempotent when invoked repeatedly", () => {
  const exchange = {
    type: "exchange",
    id: "ex-0001",
    seq: 1,
    timestamp: "2026-12-08T00:00:00.000Z",
    transport: "streamable-http",
    protocolProfile: "2025-11-25",
    direction: "client->server",
    headers: { Authorization: `Bearer ${FAKE_SK}`, "Mcp-Session-Id": "sess-1" },
    request: { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "x", arguments: { api_key: "abc" } } },
    estimatedTokens: 10,
    latencyMs: 2,
  };

  const first = redactExchange(exchange);
  assert.ok(first.redactions >= 2);
  const second = redactExchange(first.value);
  assert.equal(second.redactions, 0);
  assert.deepEqual(second.value, first.value);
});

test("writeCassetteFile with allowUnredacted warns on stderr and scanCassetteForSecrets detects leaked cross-frame SSE secret", () => {
  const dir = mkdtempSync(join(tmpdir(), "mcp-replay-redact-test-"));
  const filePath = join(dir, "unredacted.mcpreplay.jsonl");
  const originalWrite = process.stderr.write.bind(process.stderr);
  let stderrCaptured = "";
  process.stderr.write = (chunk) => {
    stderrCaptured += String(chunk);
    return true;
  };

  try {
    const half = Math.floor(FAKE_SK.length / 2);
    const cassette = {
      header: createCassetteHeader({ allowUnredacted: true }),
      exchanges: [
        {
          type: "exchange",
          id: "ex-0001",
          seq: 1,
          timestamp: "2026-12-08T00:00:00.000Z",
          transport: "streamable-http",
          protocolProfile: "2025-11-25",
          direction: "client->server",
          headers: { Authorization: `Bearer ${FAKE_SK}` },
          sseFrames: [
            { id: "1", data: JSON.stringify({ delta: FAKE_SK.slice(0, half) }) },
            { id: "2", data: JSON.stringify({ delta: FAKE_SK.slice(half) }) },
          ],
          estimatedTokens: 10,
          latencyMs: 1,
        },
      ],
    };

    const { cassette: written } = writeCassetteFile(filePath, cassette, {
      redaction: { allowUnredacted: true },
    });

    assert.match(stderrCaptured, /WARNING: Secret redaction is DISABLED/);
    assert.equal(written.header.redacted, false);
    const rawDisk = readFileSync(filePath, "utf8");
    assert.equal(rawDisk.includes(FAKE_SK), true);

    const findings = scanCassetteForSecrets(written);
    assert.ok(findings.length >= 2);
    assert.ok(findings.some((f) => f.location === "ex-0001.headers"));
    assert.ok(findings.some((f) => f.location === "ex-0001.sseFrames"));
  } finally {
    process.stderr.write = originalWrite;
    rmSync(dir, { recursive: true, force: true });
  }
});

test("redactHeaders redacts all cookies in multi Set-Cookie headers without splitting Expires dates", () => {
  const res = redactHeaders({
    "Set-Cookie":
      "sid=secret-one; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Path=/; HttpOnly, csrf=secret-two; Secure",
  });
  assert.equal(res.value["Set-Cookie"].includes("secret-one"), false);
  assert.equal(res.value["Set-Cookie"].includes("secret-two"), false);
  assert.match(res.value["Set-Cookie"], /Expires=Wed, 21 Oct 2026 07:28:00 GMT/);
  assert.match(res.value["Set-Cookie"], /sid=\[REDACTED:cookie\]/);
  assert.match(res.value["Set-Cookie"], /csrf=\[REDACTED:cookie\]/);

  // Idempotent on second pass
  const second = redactHeaders(res.value);
  assert.equal(second.redactions, 0);
  assert.equal(second.value["Set-Cookie"], res.value["Set-Cookie"]);
});

test("redactSseFrames catches secrets split across DIFFERENT JSON field names in consecutive SSE frames", () => {
  const cut = 14;
  const frames = [
    { id: "1", data: JSON.stringify({ type: "delta", delta: FAKE_SK.slice(0, cut) }) },
    { id: "2", data: JSON.stringify({ type: "final", text: FAKE_SK.slice(cut) }) },
  ];
  const res = redactSseFrames(frames);
  assert.ok(res.redactions >= 1);
  const f1 = JSON.parse(res.value[0].data);
  const f2 = JSON.parse(res.value[1].data);
  assert.equal(f1.delta, "[REDACTED:sk-key]");
  assert.equal(f2.text, "");
  assert.equal(f1.type, "delta");
  assert.equal(f2.type, "final");
});

test("redactJsonValue catches trailing-hyphen keys, Stripe sk_live keys, sensitive arrays, and compound secret suffixes", () => {
  const googleTrailingHyphen = `${FAKE_GOOGLE}-`;
  const stripeFake = ["sk", "live", "FakeStripeKey000011112222"].join("_");
  const res = redactJsonValue({
    credentials: ["plain-cred-1", "plain-cred-2"],
    db_password: "short-db-pass",
    webhook_secret: "whsec-short",
    note: `g=${googleTrailingHyphen} s=${stripeFake}`,
  });
  const serialized = JSON.stringify(res.value);
  assert.equal(serialized.includes("plain-cred-1"), false);
  assert.equal(serialized.includes("plain-cred-2"), false);
  assert.equal(serialized.includes("short-db-pass"), false);
  assert.equal(serialized.includes("whsec-short"), false);
  assert.equal(res.value.note, "g=[REDACTED:google-api-key] s=[REDACTED:sk-key]");
});

test("redactExchange and scanCassetteForSecrets cover URL query secrets and header metadata", () => {
  const unredactedCassette = {
    header: {
      ...createCassetteHeader({ allowUnredacted: true }),
      metadata: { target: `https://admin:superpass@example.com/mcp?api_key=${FAKE_SK}` },
    },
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
        path: `/mcp?tenant=acme&api_key=short-secret&note=${FAKE_SK}`,
        estimatedTokens: 1,
        latencyMs: 1,
      },
    ],
  };

  const findings = scanCassetteForSecrets(unredactedCassette);
  assert.ok(findings.some((f) => f.location === "header.metadata"));
  assert.ok(findings.some((f) => f.location === "ex-0001.path"));

  const redactedEx = redactExchange(unredactedCassette.exchanges[0]);
  assert.equal(redactedEx.value.path, "/mcp?tenant=acme&api_key=[REDACTED:query-apikey]&note=[REDACTED:sk-key]");
  assert.equal(redactExchange(redactedEx.value).redactions, 0);
});
