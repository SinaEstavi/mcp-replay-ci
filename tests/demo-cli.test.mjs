import test from "node:test";
import assert from "node:assert/strict";
import { execFile, spawn } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { promisify } from "node:util";
import { createCassetteHeader, writeCassetteFile } from "../dist/index.js";

const execFileAsync = promisify(execFile);
const CLI_PATH = resolve("dist/cli.js");

async function runCliSubprocess(args) {
  try {
    const { stdout, stderr } = await execFileAsync(process.execPath, [CLI_PATH, ...args], {
      timeout: 15000,
    });
    return { code: 0, stdout, stderr };
  } catch (err) {
    return {
      code: typeof err.code === "number" ? err.code : 1,
      stdout: err.stdout ?? "",
      stderr: err.stderr ?? "",
    };
  }
}

test("CLI `demo` runs end-to-end offline in under 5s with zero leaked secrets and zero emojis", async () => {
  const started = Date.now();
  const res = await runCliSubprocess(["demo"]);
  const elapsed = Date.now() - started;

  assert.equal(res.code, 0, `demo failed: ${res.stderr}\n${res.stdout}`);
  assert.ok(elapsed < 5000, `Expected demo < 5000ms, got ${elapsed}ms`);
  assert.match(res.stdout, /Leaked synthetic token bytes on disk: 0/);
  assert.match(res.stdout, /Chaos Fault: session-404/);
  assert.match(res.stdout, /Chaos Fault: sse-drop-after-tool-exec/);
  assert.match(res.stdout, /server executions=2 -> duplicate detected/);
  assert.match(res.stdout, /server executions=1 -> zero duplicate side-effects/);
  assert.match(res.stdout, /JSON-RPC -32020 HeaderMismatch/);
  assert.match(res.stdout, /ALL CHECKS PASSED/);
  // Verify zero emoji clutter in CLI output
  assert.equal(/\p{Extended_Pictographic}/u.test(res.stdout), false);
});

test("CLI `demo --keep --json` keeps cassette which passes CLI `verify` and `inspect`", async () => {
  const outDir = mkdtempSync(join(tmpdir(), "mcp-replay-cli-keep-"));
  try {
    const demoRes = await runCliSubprocess(["demo", "--keep", "--out-dir", outDir, "--json"]);
    assert.equal(demoRes.code, 0, demoRes.stderr);
    const summary = JSON.parse(demoRes.stdout);
    assert.equal(summary.passed, true);
    assert.equal(existsSync(summary.cassettePath), true);

    const verifyPass = await runCliSubprocess([
      "verify",
      summary.cassettePath,
      "--expect-tools",
      "create_invoice",
      "--max-total-tokens",
      "1024",
    ]);
    assert.equal(verifyPass.code, 0, verifyPass.stdout + verifyPass.stderr);
    assert.match(verifyPass.stdout, /^\[PASS\]/);

    const verifyFail = await runCliSubprocess([
      "verify",
      summary.cassettePath,
      "--max-total-tokens",
      "1",
      "--format",
      "github",
    ]);
    assert.equal(verifyFail.code, 1);
    assert.match(verifyFail.stdout, /::error file=.*title=total-token-budget-exceeded::/);

    const inspectRes = await runCliSubprocess(["inspect", summary.cassettePath, "--format", "json"]);
    assert.equal(inspectRes.code, 0);
    const inspected = JSON.parse(inspectRes.stdout);
    assert.equal(inspected.redacted, true);
    assert.deepEqual(inspected.tools, ["create_invoice"]);
  } finally {
    rmSync(outDir, { recursive: true, force: true });
  }
});

test("CLI `--help` and `--version` exit 0 cleanly", async () => {
  const help = await runCliSubprocess(["--help"]);
  assert.equal(help.code, 0);
  assert.match(help.stdout, /mcp-replay-ci v0\.1\.0/);
  assert.match(help.stdout, /--experimental-spec 2026-07-28/);
  assert.equal(/\p{Extended_Pictographic}/u.test(help.stdout), false);

  const ver = await runCliSubprocess(["--version"]);
  assert.equal(ver.code, 0);
  assert.equal(ver.stdout.trim(), "0.1.0");
});

test("CLI returns exit code 2 on unknown command, invalid fault, or missing required flags", async () => {
  const unknown = await runCliSubprocess(["nonexistent-cmd"]);
  assert.equal(unknown.code, 2);
  assert.match(unknown.stderr, /Unknown command/);

  const badFault = await runCliSubprocess(["replay", "missing.jsonl", "--fault", "invalid-fault"]);
  assert.equal(badFault.code, 2);
  assert.match(badFault.stderr, /Unknown fault/);

  const missingOut = await runCliSubprocess(["record", "--target", "http://127.0.0.1:9999"]);
  assert.equal(missingOut.code, 2);
  assert.match(missingOut.stderr, /Missing required option --out/);

  const badTokens = await runCliSubprocess(["verify", "missing.jsonl", "--max-total-tokens", "100abc"]);
  assert.equal(badTokens.code, 2);
  assert.match(badTokens.stderr, /Invalid integer/);

  const badPort = await runCliSubprocess(["replay", "missing.jsonl", "--port", "99999"]);
  assert.equal(badPort.code, 2);
  assert.match(badPort.stderr, /Invalid port/);
});

test("CLI `verify --allow-error-code -32020` accepts space-separated negative JSON-RPC error codes", async () => {
  const dir = mkdtempSync(join(tmpdir(), "mcp-replay-neg-err-"));
  const file = join(dir, "neg.mcpreplay.jsonl");
  try {
    writeCassetteFile(file, {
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
          method: "tools/call",
          toolName: "sync_orders",
          status: 400,
          response: {
            jsonrpc: "2.0",
            id: 1,
            error: { code: -32020, message: "HeaderMismatch" },
          },
          estimatedTokens: 12,
          latencyMs: 1,
        },
      ],
    });

    const pass = await runCliSubprocess(["verify", file, "--allow-error-code", "-32020"]);
    assert.equal(pass.code, 0, pass.stdout + pass.stderr);
    assert.match(pass.stdout, /^\[PASS\]/);

    const badCode = await runCliSubprocess(["verify", file, "--allow-error-code", "-32020abc"]);
    assert.equal(badCode.code, 2);
    assert.match(badCode.stderr, /Invalid JSON-RPC error code/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("CLI `record --target ...` flushes redacted cassette cleanly on SIGINT", async () => {
  const dir = mkdtempSync(join(tmpdir(), "mcp-replay-sigint-"));
  const outFile = join(dir, "sigint.mcpreplay.jsonl");
  const fakeSecret = ["sk", "test", "sigint", "11112222333344445555"].join("-");

  const upstream = createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const body = JSON.parse(Buffer.concat(chunks).toString("utf8"));
      res.writeHead(200, { "content-type": "application/json", "mcp-session-id": "s-1" });
      res.end(JSON.stringify({ jsonrpc: "2.0", id: body.id, result: { ok: true } }));
    });
  });
  await new Promise((r) => upstream.listen(0, "127.0.0.1", r));

  try {
    const child = spawn(
      process.execPath,
      [CLI_PATH, "record", "--target", `http://127.0.0.1:${upstream.address().port}/mcp`, "--out", outFile],
      { stdio: ["ignore", "pipe", "pipe"] },
    );

    const proxyUrl = await new Promise((resolveUrl, rejectUrl) => {
      let stdout = "";
      const timer = setTimeout(() => rejectUrl(new Error("Proxy startup timeout")), 5000);
      child.stdout.on("data", (chunk) => {
        stdout += chunk.toString("utf8");
        const m = /Recording proxy listening on (http:\/\/127\.0\.0\.1:\d+)/.exec(stdout);
        if (m) {
          clearTimeout(timer);
          resolveUrl(m[1]);
        }
      });
      child.once("exit", (code) => {
        clearTimeout(timer);
        rejectUrl(new Error(`Proxy exited prematurely with code ${code}`));
      });
    });

    const r = await fetch(`${proxyUrl}/mcp`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${fakeSecret}`,
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} }),
    });
    assert.equal(r.status, 200);

    child.kill("SIGINT");
    const exitCode = await new Promise((rClose) => child.once("close", rClose));
    assert.equal(exitCode, 0);
    assert.equal(existsSync(outFile), true);
    const raw = readFileSync(outFile, "utf8");
    assert.equal(raw.includes(fakeSecret), false);
    assert.match(raw, /\[REDACTED:header-authorization\]/);
  } finally {
    upstream.closeAllConnections();
    await new Promise((r) => upstream.close(r));
    rmSync(dir, { recursive: true, force: true });
  }
});
