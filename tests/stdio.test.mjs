import test from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { PassThrough } from "node:stream";
import {
  JsonRpcLineFramer,
  encodeJsonRpcLine,
  readCassetteFile,
  recordStdioProcess,
  replayStdioStream,
} from "../dist/index.js";

const FAKE_STDIO_SECRET = ["sk", "test", "stdio", "aaaabbbbccccddddeeee"].join("-");

test("JsonRpcLineFramer handles split UTF-8 chunks, CRLF, multi-message bursts, and invalid JSON lines", () => {
  const framer = new JsonRpcLineFramer();
  const payload =
    '{"jsonrpc":"2.0","id":1,"method":"ping","params":{"label":"café"}}\r\n' +
    "not-valid-json\n" +
    '{"jsonrpc":"2.0","id":2,"method":"tools/list"}\n';

  const buf = Buffer.from(payload, "utf8");
  const frames = [];
  // Feed 3 bytes at a time so multi-byte UTF-8 'é' splits across Buffer boundaries
  for (let i = 0; i < buf.length; i += 3) {
    frames.push(...framer.feed(buf.subarray(i, i + 3)));
  }
  frames.push(...framer.flush());

  assert.equal(frames.length, 3);
  assert.equal(frames[0].ok, true);
  assert.equal(frames[0].message.params.label, "café");
  assert.equal(frames[1].ok, false);
  assert.equal(frames[2].ok, true);
  assert.equal(frames[2].message.id, 2);
});

test("recordStdioProcess wraps real child MCP stdio server, redacts secrets pre-disk, and replayStdioStream replays deterministically", async () => {
  const dir = mkdtempSync(join(tmpdir(), "mcp-replay-stdio-"));
  const serverScript = join(dir, "mock-stdio-mcp.mjs");
  const cassettePath = join(dir, "stdio.mcpreplay.jsonl");

  writeFileSync(
    serverScript,
    `
import { createInterface } from "node:readline";
process.stderr.write("mock-stdio-server-ready\\n");
const rl = createInterface({ input: process.stdin });
for await (const line of rl) {
  if (!line.trim()) continue;
  const msg = JSON.parse(line);
  if (msg.method === "initialize") {
    process.stdout.write(JSON.stringify({
      jsonrpc: "2.0",
      id: msg.id,
      result: { protocolVersion: "2025-11-25", capabilities: { tools: {} } }
    }) + "\\n");
  } else if (msg.method === "notifications/initialized") {
    // Notification: no response
  } else if (msg.method === "tools/call") {
    process.stdout.write(JSON.stringify({
      jsonrpc: "2.0",
      id: msg.id,
      result: {
        content: [{ type: "text", text: "echo:" + msg.params.arguments.secretInput }]
      }
    }) + "\\n");
  }
}
`,
    "utf8",
  );

  try {
    const clientIn = new PassThrough();
    const clientOut = new PassThrough();
    const clientErr = new PassThrough();

    let outText = "";
    let errText = "";
    clientOut.on("data", (c) => (outText += c.toString("utf8")));
    clientErr.on("data", (c) => (errText += c.toString("utf8")));

    const recordPromise = recordStdioProcess({
      command: process.execPath,
      args: [serverScript],
      outFile: cassettePath,
      input: clientIn,
      output: clientOut,
      stderr: clientErr,
    });

    clientIn.write(
      encodeJsonRpcLine({
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: { protocolVersion: "2025-11-25" },
      }),
    );
    clientIn.write(
      encodeJsonRpcLine({
        jsonrpc: "2.0",
        method: "notifications/initialized",
      }),
    );
    clientIn.write(
      encodeJsonRpcLine({
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: {
          name: "secret_echo",
          arguments: { secretInput: FAKE_STDIO_SECRET },
        },
      }),
    );
    clientIn.end();

    const recResult = await recordPromise;
    assert.equal(recResult.exitCode, 0);
    assert.match(errText, /mock-stdio-server-ready/);
    assert.match(outText, /echo:/);

    // Ensure zero secret bytes hit disk in the recorded stdio cassette
    const rawDisk = readFileSync(cassettePath, "utf8");
    assert.equal(rawDisk.includes(FAKE_STDIO_SECRET), false);
    const cassette = readCassetteFile(cassettePath);
    assert.equal(cassette.header.transport, "stdio");
    assert.ok(cassette.header.redactionCount >= 2);

    // Now replay over stdio streams offline!
    const repIn = new PassThrough();
    const repOut = new PassThrough();
    let repText = "";
    repOut.on("data", (c) => (repText += c.toString("utf8")));

    const replayPromise = replayStdioStream({
      cassettePath,
      input: repIn,
      output: repOut,
    });

    repIn.write(encodeJsonRpcLine({ jsonrpc: "2.0", id: 50, method: "initialize", params: {} }));
    repIn.write(encodeJsonRpcLine({ jsonrpc: "2.0", method: "notifications/initialized" }));
    repIn.write(
      encodeJsonRpcLine({
        jsonrpc: "2.0",
        id: 51,
        method: "tools/call",
        params: { name: "secret_echo", arguments: {} },
      }),
    );
    repIn.write(encodeJsonRpcLine({ jsonrpc: "2.0", id: 52, method: "unknown/method", params: {} }));
    repIn.write("{malformed-json\n");
    repIn.end();

    const repStats = await replayPromise;
    assert.equal(repStats.requestsHandled, 3);
    assert.equal(repStats.notificationsSeen, 1);

    const lines = repText
      .trim()
      .split("\n")
      .map((l) => JSON.parse(l));
    assert.equal(lines.length, 4); // 3 requests + 1 parse error; notification produced 0 lines
    assert.equal(lines[0].id, 50);
    assert.equal(lines[0].result.protocolVersion, "2025-11-25");
    assert.equal(lines[1].id, 51);
    assert.equal(lines[1].result.content[0].text, "echo:[REDACTED:sk-key]");
    assert.equal(lines[2].id, 52);
    assert.equal(lines[2].error.code, -32601);
    assert.equal(lines[3].error.code, -32700);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("recordStdioProcess matches empty-string JSON-RPC id and CLI record/replay --stdio work end-to-end", async () => {
  const dir = mkdtempSync(join(tmpdir(), "mcp-replay-stdio-cli-"));
  const serverScript = join(dir, "echo-stdio.mjs");
  const cassettePath = join(dir, "cli-stdio.mcpreplay.jsonl");
  const cliPath = resolve("dist/cli.js");

  writeFileSync(
    serverScript,
    `
import { createInterface } from "node:readline";
for await (const line of createInterface({ input: process.stdin })) {
  if (!line.trim()) continue;
  const msg = JSON.parse(line);
  if (msg.method === "ping") {
    process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: msg.id, result: { pong: true } }) + "\\n");
  }
}
`,
    "utf8",
  );

  try {
    // 1. Direct API empty-string id ""
    const inp = new PassThrough();
    const recP = recordStdioProcess({
      command: process.execPath,
      args: [serverScript],
      outFile: join(dir, "empty-id.mcpreplay.jsonl"),
      input: inp,
      output: new PassThrough(),
      stderr: new PassThrough(),
    });
    inp.write(encodeJsonRpcLine({ jsonrpc: "2.0", id: "", method: "ping" }));
    inp.end();
    const recRes = await recP;
    assert.equal(recRes.cassette.exchanges.length, 1);
    assert.equal(recRes.cassette.exchanges[0].direction, "client->server");
    assert.equal(recRes.cassette.exchanges[0].response.result.pong, true);

    // 2. Subprocess CLI `record --stdio --out ... -- node ...`
    const recChild = spawn(
      process.execPath,
      [cliPath, "record", "--stdio", "--out", cassettePath, "--", process.execPath, serverScript],
      { stdio: ["pipe", "pipe", "pipe"] },
    );
    let recOut = "";
    recChild.stdout.on("data", (c) => (recOut += c.toString("utf8")));
    recChild.stdin.write(encodeJsonRpcLine({ jsonrpc: "2.0", id: 1, method: "ping" }));
    recChild.stdin.end();
    const recExit = await new Promise((r) => recChild.once("close", r));
    assert.equal(recExit, 0);
    assert.equal(JSON.parse(recOut.trim()).result.pong, true);

    // 3. Subprocess CLI `replay <cassette> --stdio`
    const repChild = spawn(process.execPath, [cliPath, "replay", cassettePath, "--stdio"], {
      stdio: ["pipe", "pipe", "pipe"],
    });
    let repOut = "";
    repChild.stdout.on("data", (c) => (repOut += c.toString("utf8")));
    repChild.stdin.write(encodeJsonRpcLine({ jsonrpc: "2.0", id: 99, method: "ping" }));
    repChild.stdin.end();
    const repExit = await new Promise((r) => repChild.once("close", r));
    assert.equal(repExit, 0);
    const repMsg = JSON.parse(repOut.trim());
    assert.equal(repMsg.id, 99);
    assert.equal(repMsg.result.pong, true);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
