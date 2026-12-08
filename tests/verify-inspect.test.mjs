import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  createCassetteHeader,
  formatInspectSummary,
  formatVerifyReport,
  inspectCassette,
  inspectCassetteFile,
  parseCassetteJsonl,
  verifyCassette,
  verifyCassetteFile,
  writeCassetteFile,
} from "../dist/index.js";

const FAKE_LEAK = ["sk", "test", "leak", "55556666777788889999"].join("-");

function makeCleanCassette() {
  return {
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
        method: "initialize",
        status: 200,
        responseHeaders: { "mcp-session-id": "s-1" },
        response: { jsonrpc: "2.0", id: 1, result: { protocolVersion: "2025-11-25" } },
        estimatedTokens: 20,
        latencyMs: 3,
      },
      {
        type: "exchange",
        id: "ex-0002",
        seq: 2,
        timestamp: "2026-12-08T00:00:00.010Z",
        transport: "streamable-http",
        protocolProfile: "2025-11-25",
        direction: "client->server",
        method: "tools/list",
        status: 200,
        response: {
          jsonrpc: "2.0",
          id: 2,
          result: {
            tools: [
              {
                name: "lookup_user",
                inputSchema: {
                  type: "object",
                  properties: { id: { type: "string" }, includeRoles: { type: "boolean" } },
                  required: ["id"],
                },
              },
              {
                name: "send_receipt",
                inputSchema: {
                  type: "object",
                  properties: { userId: { type: "string" } },
                  required: ["userId"],
                },
              },
            ],
          },
        },
        estimatedTokens: 60,
        latencyMs: 4,
      },
      {
        type: "exchange",
        id: "ex-0003",
        seq: 3,
        timestamp: "2026-12-08T00:00:00.020Z",
        transport: "streamable-http",
        protocolProfile: "2025-11-25",
        direction: "client->server",
        method: "tools/call",
        toolName: "lookup_user",
        status: 200,
        response: {
          jsonrpc: "2.0",
          id: 3,
          result: { content: [{ type: "text", text: "alice" }], isError: false },
        },
        estimatedTokens: 25,
        latencyMs: 5,
      },
      {
        type: "exchange",
        id: "ex-0004",
        seq: 4,
        timestamp: "2026-12-08T00:00:00.030Z",
        transport: "streamable-http",
        protocolProfile: "2025-11-25",
        direction: "client->server",
        method: "tools/call",
        toolName: "send_receipt",
        status: 200,
        response: {
          jsonrpc: "2.0",
          id: 4,
          result: { content: [{ type: "text", text: "sent" }], isError: false },
        },
        estimatedTokens: 25,
        latencyMs: 6,
      },
    ],
  };
}

test("verifyCassette passes clean cassette with expected tools, methods, and token ceilings", () => {
  const res = verifyCassette(makeCleanCassette(), "clean.mcpreplay.jsonl", {
    expectTools: ["lookup_user", "send_receipt"],
    expectMethods: ["initialize", "tools/list", "tools/call", "tools/call"],
    maxResponseTokens: 200,
    maxTotalTokens: 400,
    checkRedaction: true,
    checkSchema: true,
    checkIdempotency: true,
    checkProtocol: true,
  });
  assert.equal(res.passed, true);
  assert.deepEqual(res.toolsObserved, ["lookup_user", "send_receipt"]);
  assert.equal(res.issues.length, 0);
});

test("verifyCassette fails on token budget ceilings and supports custom tokenCounter hook", () => {
  const tightResp = verifyCassette(makeCleanCassette(), "budget.mcpreplay.jsonl", {
    maxResponseTokens: 10,
  });
  assert.equal(tightResp.passed, false);
  assert.ok(tightResp.issues.some((i) => i.code === "response-token-budget-exceeded"));

  const tightTotal = verifyCassette(makeCleanCassette(), "budget.mcpreplay.jsonl", {
    maxTotalTokens: 20,
  });
  assert.equal(tightTotal.passed, false);
  assert.ok(tightTotal.issues.some((i) => i.code === "total-token-budget-exceeded"));

  // Custom token counter that counts every response as 5 tokens -> passes ceiling 25!
  const custom = verifyCassette(makeCleanCassette(), "budget.mcpreplay.jsonl", {
    maxTotalTokens: 25,
    tokenCounter: () => 5,
  });
  assert.equal(custom.passed, true);
  assert.equal(custom.totalTokens, 20);
});

test("verifyCassette fails on unredacted secrets in headers, body, and split SSE frames", () => {
  const half = Math.floor(FAKE_LEAK.length / 2);
  const leaky = {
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
        method: "tools/call",
        toolName: "leak_tool",
        headers: { "X-Api-Key": "plain-leaked-api-key" },
        sseFrames: [
          { id: "1", data: JSON.stringify({ delta: FAKE_LEAK.slice(0, half) }) },
          { id: "2", data: JSON.stringify({ delta: FAKE_LEAK.slice(half) }) },
        ],
        estimatedTokens: 20,
        latencyMs: 1,
      },
    ],
  };

  const res = verifyCassette(leaky, "leaky.mcpreplay.jsonl", { checkRedaction: true });
  assert.equal(res.passed, false);
  assert.ok(res.issues.some((i) => i.code === "unredacted-cassette"));
  assert.ok(res.issues.some((i) => i.code === "secret-leaked" && i.message.includes("sseFrames")));
  assert.ok(res.issues.some((i) => i.code === "secret-leaked" && i.message.includes("headers")));
});

test("verifyCassette fails on tool sequence mismatch and JSON-RPC error unless error code explicitly allowed", () => {
  const c = makeCleanCassette();
  c.exchanges.push({
    type: "exchange",
    id: "ex-0005",
    seq: 5,
    timestamp: "2026-12-08T00:00:00.040Z",
    transport: "streamable-http",
    protocolProfile: "2025-11-25",
    direction: "client->server",
    method: "tools/call",
    toolName: "lookup_user",
    status: 400,
    response: { jsonrpc: "2.0", id: 5, error: { code: -32020, message: "HeaderMismatch" } },
    estimatedTokens: 15,
    latencyMs: 1,
  });

  const fail = verifyCassette(c, "err.mcpreplay.jsonl", {
    expectTools: ["lookup_user", "send_receipt"],
  });
  assert.equal(fail.passed, false);
  assert.ok(fail.issues.some((i) => i.code === "tool-sequence-mismatch"));
  assert.ok(fail.issues.some((i) => i.code === "jsonrpc-error"));

  const allowed = verifyCassette(c, "err.mcpreplay.jsonl", {
    allowErrorCodes: [-32020],
  });
  assert.equal(allowed.passed, true);
});

test("verifyCassette detects intra-cassette response drift and baseline schema regressions", () => {
  const dir = mkdtempSync(join(tmpdir(), "mcp-replay-schema-"));
  const baseFile = join(dir, "baseline.mcpreplay.jsonl");
  const currFile = join(dir, "current.mcpreplay.jsonl");

  try {
    writeCassetteFile(baseFile, makeCleanCassette());

    const regressed = makeCleanCassette();
    // 1. Remove send_receipt tool, remove includeRoles property, and add newly required field 'region' on lookup_user
    regressed.exchanges[1].response.result.tools = [
      {
        name: "lookup_user",
        inputSchema: {
          type: "object",
          properties: { id: { type: "string" }, region: { type: "string" } },
          required: ["id", "region"],
        },
      },
    ];
    // 2. Drift lookup_user result keys on a second call
    regressed.exchanges.push({
      type: "exchange",
      id: "ex-0005",
      seq: 5,
      timestamp: "2026-12-08T00:00:00.050Z",
      transport: "streamable-http",
      protocolProfile: "2025-11-25",
      direction: "client->server",
      method: "tools/call",
      toolName: "lookup_user",
      status: 200,
      response: { jsonrpc: "2.0", id: 5, result: { content: [{ type: "text", text: "bob" }] } }, // missing isError key
      estimatedTokens: 20,
      latencyMs: 2,
    });
    writeCassetteFile(currFile, regressed);

    const res = verifyCassetteFile(currFile, { baselinePath: baseFile });
    assert.equal(res.passed, false);
    const codes = res.issues.map((i) => i.code);
    assert.ok(codes.includes("schema-baseline-tool-removed"));
    assert.ok(codes.includes("schema-baseline-new-required-field"));
    assert.ok(codes.includes("schema-baseline-property-removed"));
    assert.ok(codes.includes("schema-response-drift"));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("formatVerifyReport emits valid JSON and GitHub Actions annotations, and inspectCassetteFile summarizes cassette", () => {
  const dir = mkdtempSync(join(tmpdir(), "mcp-replay-fmt-"));
  const file = join(dir, "sample.mcpreplay.jsonl");

  try {
    writeCassetteFile(file, makeCleanCassette());
    const failRes = verifyCassetteFile(file, { maxTotalTokens: 5 });

    const jsonOut = formatVerifyReport(failRes, "json");
    const parsed = JSON.parse(jsonOut);
    assert.equal(parsed.passed, false);

    const ghOut = formatVerifyReport(failRes, "github");
    assert.match(ghOut, /^::error file=.*,line=1,title=total-token-budget-exceeded::/m);
    assert.match(ghOut, /^::notice file=.*,title=mcp-replay-ci verify::FAIL/m);

    const summary = inspectCassetteFile(file);
    assert.equal(summary.exchangeCount, 4);
    assert.deepEqual(summary.tools, ["lookup_user", "send_receipt"]);
    assert.equal(summary.totalLatencyMs, 18);

    const text = formatInspectSummary(summary, "text");
    assert.match(text, /Profile:\s+2025-11-25/);
    assert.match(text, /Tools:\s+lookup_user -> send_receipt/);
    assert.equal(JSON.parse(formatInspectSummary(summary, "json")).exchangeCount, 4);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("inspectCassette reports JSON-RPC errors inside sseFrames and verifyCassette flags header metadata / path leaks", () => {
  const cassette = {
    header: {
      ...createCassetteHeader({ allowUnredacted: true }),
      metadata: { target: `https://user:secretpass@example.com/mcp` },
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
        path: `/mcp?api_key=${FAKE_LEAK}`,
        method: "tools/call",
        toolName: "broken_tool",
        status: 200,
        sseFrames: [
          {
            id: "1",
            data: JSON.stringify({
              jsonrpc: "2.0",
              id: 1,
              error: { code: -32603, message: "Internal error" },
            }),
          },
        ],
        estimatedTokens: 15,
        latencyMs: 2,
      },
    ],
  };

  const summary = inspectCassette(cassette, "sse-err.mcpreplay.jsonl");
  assert.equal(summary.errors.length, 1);
  assert.equal(summary.errors[0].code, -32603);

  const verified = verifyCassette(cassette, "sse-err.mcpreplay.jsonl", {
    checkRedaction: true,
    allowErrorCodes: [-32603],
  });
  assert.equal(verified.passed, false);
  const metaLeak = verified.issues.find(
    (i) => i.code === "secret-leaked" && i.message.includes("header.metadata"),
  );
  assert.ok(metaLeak);
  assert.equal(metaLeak.line, 1);
  assert.ok(
    verified.issues.some((i) => i.code === "secret-leaked" && i.message.includes("ex-0001.path")),
  );
});

test("formatVerifyReport escapes GitHub Actions workflow-command characters in file=, title=, message, and header.specSnapshot", () => {
  const maliciousCassette = makeCleanCassette();
  maliciousCassette.header.specSnapshot =
    "2025-11-25%100\r\n::error title=pwn::injected,extra:val";

  const maliciousPath =
    "fixtures/evil:file,name%2\r\n::add-mask::secret.mcpreplay.jsonl";

  const res = verifyCassette(maliciousCassette, maliciousPath, {
    maxTotalTokens: 1,
  });
  assert.equal(res.passed, false);

  // Also test message escaping with % / \r / \n
  res.issues.push({
    severity: "warning",
    code: "warn:code,x%1\r\n::error::bad",
    line: 2,
    message: "line1%50\r\n::set-env name=EVIL::1",
  });

  const ghOut = formatVerifyReport(res, "github");
  assert.equal(ghOut.includes("\r"), false, "Output must not contain raw CR");

  const lines = ghOut.split("\n");
  assert.equal(
    lines.length,
    res.issues.length + 1,
    `Expected exact line count with zero injected command lines, got:\n${ghOut}`,
  );

  const expectedFile =
    "fixtures/evil%3Afile%2Cname%252%0D%0A%3A%3Aadd-mask%3A%3Asecret.mcpreplay.jsonl";
  const expectedSnapshot =
    "2025-11-25%25100%0D%0A%3A%3Aerror title=pwn%3A%3Ainjected%2Cextra%3Aval";

  for (const line of lines) {
    assert.match(line, /^::(?:error|warning|notice) file=/);
    assert.ok(line.includes(`file=${expectedFile}`), `Missing escaped file= in: ${line}`);
  }

  const warningLine = lines.find((l) => l.startsWith("::warning "));
  assert.ok(warningLine);
  assert.ok(
    warningLine.includes("title=warn%3Acode%2Cx%251%0D%0A%3A%3Aerror%3A%3Abad::"),
    `Unexpected warning title escaping: ${warningLine}`,
  );
  assert.ok(
    warningLine.endsWith("::line1%2550%0D%0A::set-env name=EVIL::1"),
    `Unexpected warning message escaping: ${warningLine}`,
  );

  const noticeLine = lines[lines.length - 1];
  assert.ok(noticeLine.startsWith(`::notice file=${expectedFile},title=mcp-replay-ci verify::FAIL`));
  assert.ok(
    noticeLine.includes(`profile=${expectedSnapshot})`),
    `Unexpected specSnapshot escaping: ${noticeLine}`,
  );

  // Also ensure malformed non-string header.specSnapshot (e.g. {"toString":1,"valueOf":1}) from untrusted PR JSONL never throws
  const weirdJsonl = `${JSON.stringify({
    type: "header",
    format: "mcp-replay-ci/cassette",
    formatVersion: 1,
    createdAt: "2026-12-08T00:00:00.000Z",
    protocolProfile: "2025-11-25",
    specSnapshot: { toString: 1, valueOf: 1, inject: "\r\n::error::pwn" },
    transport: "streamable-http",
    redacted: true,
    redactionCount: 0,
    toolVersion: "0.1.0",
  })}\n`;
  const weirdCassette = parseCassetteJsonl(weirdJsonl);
  const weirdRes = verifyCassette(weirdCassette, "untrusted:file,name.mcpreplay.jsonl");
  const weirdGh = formatVerifyReport(weirdRes, "github");
  assert.equal(weirdGh.split("\n").length, 1);
  assert.equal(weirdGh.includes("\r"), false);
  assert.match(weirdGh, /^::notice file=untrusted%3Afile%2Cname\.mcpreplay\.jsonl,title=mcp-replay-ci verify::PASS /);
  assert.equal(weirdGh.includes("::error::pwn"), false);
  const weirdText = formatVerifyReport(weirdRes, "text");
  assert.match(weirdText, /^\[PASS\] untrusted:file,name\.mcpreplay\.jsonl/);
});
