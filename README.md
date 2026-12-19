# mcp-replay-ci

Zero-runtime-dependency MCP cassette recorder, offline deterministic replayer, chaos fault injector, and CI verifier for Node.js (`>=22.13`).

- **Zero runtime dependencies**: uses only Node.js built-in modules (`node:http`, `node:crypto`, `node:fs`, `node:child_process`, `node:util`, `node:zlib`).
- **Zero telemetry; offline replay/verify by default**, with network traffic only to the `--target` you explicitly specify.
- **Pre-disk secret redaction ON by default**: redacts credentials across HTTP headers, JSON-RPC bodies, and Server-Sent Events (`text/event-stream`) including secrets split across consecutive SSE `data:` chunks before any byte is written to disk.
- **Deterministic transport chaos testing**: 6 reproducible fault modes including `sse-drop-after-tool-exec` to catch duplicate side-effect execution of non-idempotent tools after stream disconnects.

---

## Quickstart (60-Second Zero-API-Key Demo)

Clone and build from source, then run the self-contained local demo (boots an embedded localhost MCP server and recording proxy on ephemeral `127.0.0.1:0` ports and finishes in under 2 seconds):

```bash
git clone https://github.com/SinaEstavi/mcp-replay-ci.git && cd mcp-replay-ci && npm ci && npm run build && node dist/cli.js demo
```

> **Release status:** `mcp-replay-ci` is currently distributed from source on `main`. npm package publication (`npx mcp-replay-ci`) follows on the tagged `v0.1.0` release.

The demo executes 5 live steps against `127.0.0.1`:
1. Records a `2025-11-25` Streamable-HTTP session containing a synthetic fake token in both `Authorization` headers and split across two consecutive SSE `data:` frames, verifying zero raw secret bytes touch disk.
2. Injects `session-404` on an active `Mcp-Session-Id` and verifies clean re-initialization without stale-session retry loops.
3. Injects `sse-drop-after-tool-exec` on a non-idempotent tool (`create_invoice`), demonstrating a naive retrying client triggering `executions=2` (CI FAIL) versus a `Last-Event-ID` resuming client completing with `executions=1` (CI PASS).
4. Injects `ows-header` under `--experimental-spec 2026-07-28` and verifies JSON-RPC `-32020 HeaderMismatch` handling.
5. Runs `verify` on the recorded `.mcpreplay.jsonl` cassette (redaction check, tool call sequence, error absence, schema stability, token-budget ceilings).

Pass `--keep` to retain the generated `.mcpreplay.jsonl` cassette in the temp directory.

---

## Protocol Profiles

### Default Stable Profile: `2025-11-25`

- **`stdio` transport**: newline-delimited JSON-RPC 2.0 framing (`\n` terminated), safe multi-byte UTF-8 and partial-chunk reassembly, transparent `stderr` passthrough.
- **Streamable HTTP transport**: stateful `initialize` + `Mcp-Session-Id` lifecycle, `notifications/initialized` (`202 Accepted`), `DELETE` session teardown, `application/json` and `text/event-stream` (SSE) responses, standalone `GET` SSE stream, and `Last-Event-ID` resume.

### Experimental Draft Profile: `--experimental-spec 2026-07-28`

Clearly tagged in cassette headers as `2026-07-28 draft as of 2026-12-08`. Implements:
- **SEP-2567**: stateless transport with no `Mcp-Session-Id` header (disallowed in request/response headers).
- **SEP-2575**: `server/discover`, `_meta` negotiation (`io.modelcontextprotocol/protocolVersion`, `io.modelcontextprotocol/clientCapabilities`), and `subscriptions/listen` `POST` SSE streams with deterministic stream-close subscription cancellation.
- **SEP-2243**: routing headers (`Mcp-Method`, `Mcp-Name`, `x-mcp-header`) with RFC 9110 `1*tchar` validation, Base64 UTF-8 whitespace handling, and JSON-RPC `-32020 HeaderMismatch` responses.
- **SEP-2322**: Multi-Round Tool Results (`resultType: "complete" | "input_required"`).
- **SEP-2549**: response caching metadata validation (`ttlMs` non-negative integer, `cacheScope`).

---

## Pre-Disk Secret Redaction

Redaction runs in memory BEFORE any `.mcpreplay.jsonl` byte is written to disk:

- **HTTP headers**: `Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key`, sensitive `*token*`/`*secret*`/`*key*`/`*password*` headers, plus custom `--redact-header` names. Protocol headers (`Mcp-Session-Id`, `Mcp-Method`, `Mcp-Name`, `Last-Event-ID`, `x-mcp-header`) are preserved for replay while still scanned for embedded secret values.
- **JSON-RPC request & response bodies**: Bearer/Basic credentials, JWTs (`eyJ...`), `sk-*`, `ghp_*` / `github_pat_*`, `AIza*`, AWS `AKIA*`/`ASIA*`, Slack `xox*`, PEM private keys, credentialed URLs, sensitive field names (`password`, `secret`, `api_key`, `access_token`, etc.), and high-entropy values under secret-adjacent field names. Safe MCP protocol fields (`progressToken`, `continuationToken`, `nextCursor`) are preserved unless their value matches a secret pattern.
- **SSE streams (including split chunks)**: scans individual SSE frames AND reassembles both JSON text-leaf delta streams and raw consecutive `data:` chunks to redact secrets split across consecutive SSE frames while keeping JSON frames syntactically valid.

Redaction is never disabled silently. Passing `--allow-unredacted` prints an explicit warning to `stderr` and writes `"redacted": false` in the cassette header, which causes `mcp-replay-ci verify` to fail by default.

---

## Deterministic Transport Chaos Faults

Pass `--fault <name>` or `--fault <name>:<param>` to `record` or `replay`:

| Fault | Parameter | What It Tests |
| --- | --- | --- |
| `sse-drop-mid-stream` | `maxDrops` (default `1`; use `3` for `maxRetries: 2`) | Drops SSE mid-response to test retry exhaustion (`maxRetries: 2`) and client stream recovery. |
| `sse-drop-after-tool-exec` | `maxDrops` (default `1`) | Executes `tools/call` on the server first, caches the completed result under an SSE event ID, then drops TCP before delivering the result. Tracks server execution count per logical call and fails CI if reconnect triggers duplicate execution (`executions > 1`). |
| `session-404` | `count` (default `1`) | Injects HTTP `404` on an active `Mcp-Session-Id` request; verifies the client clears the stale session ID and cleanly re-initializes instead of retrying in a loop. |
| `ows-header` | `count` (default `1`) | Injects RFC 9110 leading/trailing whitespace on `Mcp-Name` / `x-mcp-header` to verify `-32020 HeaderMismatch` handling under `--experimental-spec 2026-07-28`. |
| `oauth-401` | `count` (default `1`) | Injects HTTP `401` with RFC 9728 `WWW-Authenticate` Bearer `resource_metadata` challenge and serves local `/.well-known/oauth-protected-resource` offline. |
| `slow-chunk` | `delayMs` (default `150`) | Injects deterministic per-chunk latency to test client timeout enforcement. |

---

## CLI Reference

From a source build, invoke the CLI with `node dist/cli.js <command>` (or run `npm link` to expose `mcp-replay-ci` locally). Once the tagged `v0.1.0` release is published to npm, you will also be able to run `npx mcp-replay-ci <command>`.

### `record`

Record Streamable HTTP via reverse proxy:

```bash
node dist/cli.js record \
  --target http://127.0.0.1:8080/mcp \
  --out fixtures/session.mcpreplay.jsonl \
  --port 8787
```

Record a `stdio` MCP server:

```bash
node dist/cli.js record \
  --stdio \
  --out fixtures/stdio.mcpreplay.jsonl \
  -- node ./my-mcp-server.js
```

### `replay`

Start a deterministic local Streamable-HTTP replay server:

```bash
node dist/cli.js replay fixtures/session.mcpreplay.jsonl \
  --port 8787 \
  --fault sse-drop-after-tool-exec
```

Replay over `stdio`:

```bash
node dist/cli.js replay fixtures/stdio.mcpreplay.jsonl --stdio
```

### `verify`

Run CI assertions on one or more recorded cassettes:

```bash
node dist/cli.js verify fixtures/session.mcpreplay.jsonl \
  --expect-tools create_invoice \
  --max-response-tokens 256 \
  --max-total-tokens 1024 \
  --baseline fixtures/baseline.mcpreplay.jsonl \
  --format github
```

Key flags:
- `--check-redaction` (ON by default): fails if `redacted: false` or any unredacted secret (including cross-frame SSE leaks) is detected.
- `--expect-tools <t1,t2,...>`: asserts exact `tools/call` sequence order.
- `--expect-methods <m1,m2,...>`: asserts exact JSON-RPC method sequence order.
- `--max-response-tokens <n>` / `--max-total-tokens <n>`: enforces deterministic token-budget ceilings.
- `--baseline <file>`: detects breaking tool removals, removed input properties, or newly added required fields in `tools/list`.
- `--allow-errors` / `--allow-error-code <code>`: allow expected JSON-RPC error codes (for example `-32020` in negative test cassettes).
- `--format text|json|github`: human text, machine JSON, or GitHub Actions annotations.

### `inspect`

Summarize cassette metadata, methods, tools, SSE frames, faults, and token estimates:

```bash
node dist/cli.js inspect fixtures/session.mcpreplay.jsonl
node dist/cli.js inspect fixtures/session.mcpreplay.jsonl --format json
```

---

## Deterministic Token Estimation

To stay 100% offline with zero runtime dependencies, `mcp-replay-ci` estimates payload tokens using the transparent formula:

```
estimatedTokens(text) = text.length === 0 ? 0 : Math.max(1, Math.ceil(Buffer.byteLength(text, "utf8") / 4))
```

For programmatic callers that require a model-specific tokenizer, pass a custom `tokenCounter: (text: string) => number` function to `verifyCassette`, `verifyCassetteFile`, `inspectCassette`, `CassetteRecorder`, or `startHttpRecorderProxy`.

---

## GitHub Action

Add deterministic MCP cassette checks to pull requests using the included composite action:

```yaml
- uses: SinaEstavi/mcp-replay-ci@main
  with:
    cassettes: "fixtures/*.mcpreplay.jsonl"
    expect-tools: "create_invoice"
    max-response-tokens: "512"
    max-total-tokens: "4096"
    format: "github"
```

By default (`version: "local"`), the action builds and runs directly from the checked-out action repository without requiring a published `mcp-replay-ci` npm package. Once the tagged `v0.1.0` release is published to npm, you can also pass an explicit semver `version` input (for example `version: "0.1.0"`).

---

## Programmatic API

From a source build (`npm run build`), import from `./dist/index.js` (or from `"mcp-replay-ci"` once the tagged `v0.1.0` release is published to npm):

```ts
import {
  startHttpRecorderProxy,
  startHttpReplayServer,
  verifyCassetteFile,
  parseFaultSpec,
} from "./dist/index.js";

const replay = await startHttpReplayServer({
  cassettePath: "fixtures/session.mcpreplay.jsonl",
  faults: [parseFaultSpec("session-404")],
});

// Point your MCP client at `${replay.url}/mcp`
const report = replay.getChaosReport();
await replay.close();

const result = verifyCassetteFile("fixtures/session.mcpreplay.jsonl", {
  checkRedaction: true,
  maxTotalTokens: 2048,
});
if (!result.passed) {
  process.exitCode = 1;
}
```

---

## Cassette Format (`.mcpreplay.jsonl`)

Cassettes are newline-delimited JSON (`.mcpreplay.jsonl`):
- Line 1: `header` record (`format: "mcp-replay-ci/cassette"`, `formatVersion: 1`, `protocolProfile`, `specSnapshot`, `transport`, `redacted`, `redactionCount`, `toolVersion`).
- Lines 2+: ordered `exchange` records (`id`, `seq`, `transport`, `protocolProfile`, `direction`, `method`, `toolName`, `request`, `headers`, `responseHeaders`, `status`, `response`, `sseFrames`, `estimatedTokens`, `latencyMs`, `faultInjected`).

---

## Architecture Blueprint & Companion Research

![Deterministic MCP Cassette Replay & Transport Chaos Blueprint](./docs/architecture-blueprint.webp)

- **Interactive Lab Kit (7:46 Video w/ 5-Lang Captions, 14-Slide PDF, 12-Question Quiz, 18 Flashcards):** [sinaestavi.com/lab/mcp-replay-ci/](https://sinaestavi.com/lab/mcp-replay-ci/)
- **Canonical Systems Paper:** [*Offline Deterministic MCP Cassette Replay & Transport Chaos Testing*](https://sinaestavi.com/lab/research/deterministic-mcp-cassette-replay-chaos/)
- **64-Minute Architectural Deep Dive Podcast (EN):** [sinaestavi.com/podcast/deterministic-mcp-cassette-replay-chaos/](https://sinaestavi.com/podcast/deterministic-mcp-cassette-replay-chaos/) · **Persian Deep Dive (FA):** [sinaestavi.com/fa/podcast/deterministic-mcp-cassette-replay-chaos/](https://sinaestavi.com/fa/podcast/deterministic-mcp-cassette-replay-chaos/)
- **Offline Architecture Briefing:** [`docs/architecture-study-guide.md`](./docs/architecture-study-guide.md)
- **Machine-Readable Agent Skill:** [`SKILL.md`](./SKILL.md) (hosted copy: [sinaestavi.com/lab/skills/mcp-replay-ci.md](https://sinaestavi.com/lab/skills/mcp-replay-ci.md))

## Agent Skill

This repository ships [SKILL.md](./SKILL.md) at the root so Claude Code, Codex CLI, Gemini CLI, and Cursor can invoke `mcp-replay-ci demo`, `record`, `replay --fault`, `verify`, and `inspect` offline without live API keys.

---

## License

MIT License. Copyright (c) 2026 Sina Estavi.
