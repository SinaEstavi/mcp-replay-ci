# mcp-replay-ci

[![CI](https://github.com/SinaEstavi/mcp-replay-ci/actions/workflows/ci.yml/badge.svg)](https://github.com/SinaEstavi/mcp-replay-ci/actions/workflows/ci.yml)
[![npm version](https://img.shields.io/npm/v/mcp-replay-ci.svg)](https://www.npmjs.com/package/mcp-replay-ci)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Zero Dependencies](https://img.shields.io/badge/runtime_deps-0-brightgreen.svg)](package.json)

**SSE stream drops right after your MCP server executes `create_invoice` — naive clients retry and bill twice; `mcp-replay-ci` catches it offline in CI.**

`mcp-replay-ci` is a zero-runtime-dependency MCP cassette recorder, offline deterministic replayer, pre-disk secret redactor, transport chaos fault injector, and CI verifier for Node.js (`>=22.13`).

## Live Offline Demo Output (`node dist/cli.js demo`)

Captured verbatim on `127.0.0.1` (`0` API keys, `0` external network calls, `~60ms`):

```text
$ node dist/cli.js demo
mcp-replay-ci v0.1.0 -- offline local demo (zero API keys, 127.0.0.1)

[1/5] Record + Pre-Disk Redaction (profile: 2025-11-25)
      Recorded 4 exchanges; 3 redactions applied (header + split SSE chunks).
      Leaked synthetic token bytes on disk: 0

[2/5] Chaos Fault: session-404
      Injected HTTP 404 on active Mcp-Session-Id -> client cleared stale session and re-initialized.
      Recovered: yes (stale retries: 0)

[3/5] Chaos Fault: sse-drop-after-tool-exec (idempotency guard)
      Naive retry client:            server executions=2 -> duplicate detected (CI FAIL as expected)
      Last-Event-ID resume client:   server executions=1 -> zero duplicate side-effects (CI PASS)

[4/5] Chaos Fault: ows-header (--experimental-spec 2026-07-28 draft as of 2026-12-08)
      OWS-padded Mcp-Name rejected with JSON-RPC -32020 HeaderMismatch.

[5/5] Offline CI Verify
      Result: PASS (tools=[create_invoice], total_tokens=201)

Demo completed in 60ms (ALL CHECKS PASSED).
Cleaned up temporary demo directory (pass --keep to preserve cassette).
```

## Quickstart (Zero API Keys)

Requires Node.js `>=22.13.0` (`0` runtime dependencies, `0` telemetry).

```bash
# Once v0.1.0 is published to npm (pending initial registry release):
npx mcp-replay-ci demo

# Run from source today:
git clone https://github.com/SinaEstavi/mcp-replay-ci.git
cd mcp-replay-ci
npm ci
npm run build
node dist/cli.js demo
```

Pass `--keep` to preserve the generated `.mcpreplay.jsonl` cassette in the temporary directory.

## Why `mcp-replay-ci`?

| Capability | Live Upstream MCP Tests | Generic HTTP Proxy / VCR | `mcp-replay-ci` |
| --- | --- | --- | --- |
| Offline deterministic CI replay (zero API keys) | No | Partial (HTTP only) | **Yes** (Streamable HTTP + `stdio`) |
| Pre-disk secret scrubbing across split SSE `data:` frames | No | Rare / post-hoc | **Yes** (in-memory before disk write, ON by default) |
| Post-tool-execution SSE drop (`create_invoice` double-billing check) | Flaky / unsafe | No | **Yes** (`sse-drop-after-tool-exec`) |
| Stale `Mcp-Session-Id` HTTP `404` re-init verification | Hard to trigger | Manual | **Yes** (`session-404`) |
| Offline RFC 9728 OAuth `401` challenge + token-budget / schema regression gate | No | No | **Yes** (`oauth-401`, `verify --baseline --max-total-tokens`) |

## Protocol Profiles & Draft Scope

### Default Stable Profile: `2025-11-25`

- **`stdio` transport**: newline-delimited JSON-RPC 2.0 framing (`\n` terminated), safe multi-byte UTF-8 and partial-chunk reassembly, transparent `stderr` passthrough.
- **Streamable HTTP transport**: `initialize`, `notifications/initialized` (`202 Accepted`), optional `Mcp-Session-Id` lifecycle (where servers choose to assign sessions) and `DELETE` teardown, `application/json` and `text/event-stream` (SSE) responses, standalone `GET` SSE streams, and optional `Last-Event-ID` event replay.

### Experimental Draft Profile: `--experimental-spec 2026-07-28`

> **Experimental Draft Notice:** `--experimental-spec 2026-07-28` is an **opt-in draft-tracking snapshot** (tagged in cassettes as `2026-07-28 draft as of 2026-12-08`) modeled on early draft SEP proposals (`SEP-2567`, `SEP-2575`, `SEP-2243`, `SEP-2322`, `SEP-2549`). Those SEP identifiers and wire details were **not** frozen as a final MCP release and may diverge from published or later MCP revisions (for example: this snapshot checks a literal `x-mcp-header` rather than schema-marked `Mcp-Param-<name>` headers, enforces snapshot-specific `cacheScope` values, and `sse-drop-after-tool-exec` duplicate counting is calibrated for `2025-11-25` `Last-Event-ID` resumption rather than stateless idempotency-key retries). Use the default `2025-11-25` profile for stable conformance testing.

Snapshot behaviors implemented under `--experimental-spec 2026-07-28`:
- Draft stateless transport mode disallowing `Mcp-Session-Id` headers (`SEP-2567` draft concept).
- Draft `server/discover`, `_meta` negotiation (`io.modelcontextprotocol/protocolVersion`, `io.modelcontextprotocol/clientCapabilities`), and `subscriptions/listen` `POST` SSE streams with stream-close cancellation (`SEP-2575` draft concept).
- Draft routing headers (`Mcp-Method`, `Mcp-Name`, `x-mcp-header`) with RFC 9110 `1*tchar` validation, Base64 UTF-8 whitespace checks, and JSON-RPC `-32020 HeaderMismatch` responses (`SEP-2243` draft concept).
- Draft multi-round tool results (`resultType: "complete" | "input_required"`) (`SEP-2322` draft concept).
- Draft response caching metadata checks (`ttlMs` non-negative integer, `cacheScope`) (`SEP-2549` draft concept).

## Pre-Disk Secret Redaction

Redaction runs in memory **before** any `.mcpreplay.jsonl` byte is written to disk (see [`SECURITY.md`](./SECURITY.md) for the full threat model):

- **HTTP headers**: `Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key`, sensitive `*token*`/`*secret*`/`*key*`/`*password*` headers, plus custom `--redact-header` names. Protocol headers (`Mcp-Session-Id`, `Mcp-Method`, `Mcp-Name`, `Last-Event-ID`, `x-mcp-header`) are preserved for replay while still scanned for embedded secret values.
- **JSON-RPC request & response bodies**: Bearer/Basic credentials, JWTs (`eyJ...`), `sk-*`, `ghp_*` / `github_pat_*`, `AIza*`, AWS `AKIA*`/`ASIA*`, Slack `xox*`, PEM private keys, credentialed URLs, sensitive field names (`password`, `secret`, `api_key`, `access_token`, etc.), and high-entropy values under secret-adjacent field names. Safe protocol/pagination fields (`progressToken`, `continuationToken`, `nextCursor`) are preserved unless their value matches a secret pattern.
- **SSE streams (including split chunks)**: scans individual SSE frames AND reassembles both JSON text-leaf delta streams and raw consecutive `data:` chunks to redact **known-pattern secrets** split across consecutive SSE frames while keeping JSON frames syntactically valid. *(Boundary: arbitrary unlabelled strings—such as a plain password without a key name or recognizable token prefix split across raw text frames—may not match pattern detectors; always use synthetic test fixtures and review cassettes before committing.)*

Redaction is never disabled silently. Passing `--allow-unredacted` prints an explicit warning to `stderr` and writes `"redacted": false` in the cassette header, which causes `mcp-replay-ci verify` to fail by default.

## Deterministic Transport Chaos Faults

Pass `--fault <name>` or `--fault <name>:<param>` to `record` or `replay`:

| Fault | Parameter | What It Tests |
| --- | --- | --- |
| `sse-drop-mid-stream` | `maxDrops` (default `1`; use `3` for a client with `maxRetries: 2`) | Drops SSE mid-response to test retry exhaustion and client stream recovery. |
| `sse-drop-after-tool-exec` | `maxDrops` (default `1`) | Executes `tools/call` on the server first, caches the completed result under an SSE event ID, then drops TCP before delivering the result. Tracks server execution count per logical call and fails CI if reconnect triggers duplicate execution (`executions > 1`, designed for `2025-11-25` `Last-Event-ID` resume). |
| `session-404` | `count` (default `1`) | Injects HTTP `404` on an active `Mcp-Session-Id` request; verifies the client clears the stale session ID and cleanly re-initializes instead of retrying in a loop. |
| `ows-header` | `count` (default `1`) | Under `record`, sends a whitespace-padded `Mcp-Name` and invalid `x-mcp-header` to test upstream `-32020 HeaderMismatch` rejection; under `replay`, returns `-32020 HeaderMismatch` directly on the first request to test client error handling (intended for `--experimental-spec 2026-07-28`). |
| `oauth-401` | `count` (default `1`) | Injects HTTP `401` with RFC 9728 `WWW-Authenticate` Bearer `resource_metadata` challenge and serves local `/.well-known/oauth-protected-resource` offline. |
| `slow-chunk` | `delayMs` (default `150`) | Injects deterministic per-chunk latency to test client timeout enforcement. |

## CLI Reference

From a source build, invoke the CLI with `node dist/cli.js <command>` (or run `npm link` to expose `mcp-replay-ci` locally). Once `v0.1.0` is published to npm, you can also run `npx mcp-replay-ci <command>`.

### `record`

Record Streamable HTTP via reverse proxy (binds `127.0.0.1` by default; zero telemetry, network only to `--target`):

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

Run offline CI assertions on one or more recorded cassettes:

```bash
node dist/cli.js verify fixtures/session.mcpreplay.jsonl \
  --expect-tools create_invoice \
  --max-response-tokens 256 \
  --max-total-tokens 1024 \
  --baseline fixtures/baseline.mcpreplay.jsonl \
  --format github
```

Key flags:
- `--check-redaction` (ON by default): fails if `redacted: false` or any unredacted secret (including cross-frame known-pattern SSE leaks) is detected.
- `--expect-tools <t1,t2,...>`: asserts exact `tools/call` sequence order.
- `--expect-methods <m1,m2,...>`: asserts exact JSON-RPC method sequence order.
- `--max-response-tokens <n>` / `--max-total-tokens <n>`: enforces deterministic token-budget ceilings.
- `--baseline <file>`: detects breaking tool removals, removed input properties, or newly added required fields in `tools/list`.
- `--allow-errors` / `--allow-error-code <code>`: allow expected JSON-RPC error codes (for example `-32020` in negative test cassettes).
- `--format text|json|github`: human text, machine JSON, or escaped GitHub Actions annotations.

### `inspect`

Summarize cassette metadata, methods, tools, SSE frames, faults, and token estimates:

```bash
node dist/cli.js inspect fixtures/session.mcpreplay.jsonl
node dist/cli.js inspect fixtures/session.mcpreplay.jsonl --format json
```

## Deterministic Token Estimation

To stay 100% offline with zero runtime dependencies, `mcp-replay-ci` estimates payload tokens using the transparent formula:

```text
estimatedTokens(text) = text.length === 0 ? 0 : Math.max(1, Math.ceil(Buffer.byteLength(text, "utf8") / 4))
```

For programmatic callers that require a model-specific tokenizer, pass a custom `tokenCounter: (text: string) => number` function to `verifyCassette`, `verifyCassetteFile`, `inspectCassette`, `CassetteRecorder`, or `startHttpRecorderProxy`.

## GitHub Action

Add deterministic MCP cassette checks to pull requests using the included composite action:

```yaml
- uses: SinaEstavi/mcp-replay-ci@v0.1.0
  with:
    cassettes: "fixtures/*.mcpreplay.jsonl"
    expect-tools: "create_invoice"
    max-response-tokens: "512"
    max-total-tokens: "4096"
    format: "github"
```

By default (`version: "local"`), the action builds and runs directly from the checked-out action repository without requiring a published `mcp-replay-ci` npm package. Once `v0.1.0` is published to npm, you can also pass an explicit semver `version` input (for example `version: "0.1.0"`).

## Programmatic API

From a source build (`npm run build`), import from `./dist/index.js` (or from `"mcp-replay-ci"` once `v0.1.0` is published to npm):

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

## Cassette Format (`.mcpreplay.jsonl`)

Cassettes are newline-delimited JSON (`.mcpreplay.jsonl`):
- Line 1: `header` record (`format: "mcp-replay-ci/cassette"`, `formatVersion: 1`, `protocolProfile`, `specSnapshot`, `transport`, `redacted`, `redactionCount`, `toolVersion`).
- Lines 2+: ordered `exchange` records (`id`, `seq`, `transport`, `protocolProfile`, `direction`, `method`, `toolName`, `request`, `headers`, `responseHeaders`, `status`, `response`, `sseFrames`, `estimatedTokens`, `latencyMs`, `faultInjected`).

## Coding-Agent Verification Suite (`caserig` Ecosystem)

`mcp-replay-ci` is part of a composable, zero-dependency offline verification suite centered on [`caserig`](https://github.com/SinaEstavi/caserig):

- **[`caserig`](https://github.com/SinaEstavi/caserig)** — *Mock the model, test the harness.* Coding-agent harness conformance suite for Claude Code, Codex CLI, and Gemini CLI at `$0` model cost.
- **[`mcp-replay-ci`](https://github.com/SinaEstavi/mcp-replay-ci)** — wire-level MCP cassette recorder, offline replayer, pre-disk secret redactor, and transport chaos verifier.
- **[`model-abi-diff`](https://github.com/SinaEstavi/model-abi-diff)** — cross-provider JSON Schema and MCP `tools/list` static compatibility linter (`REJECT` vs `SILENT_STRIP`).

## Architecture Blueprint & Companion Research

![Deterministic MCP Cassette Replay & Transport Chaos Blueprint](./docs/architecture-blueprint.webp)

- **Interactive Lab Kit (Video, Slides, Quiz, Flashcards):** [sinaestavi.com/lab/mcp-replay-ci/](https://sinaestavi.com/lab/mcp-replay-ci/)
- **Canonical Systems Paper:** [*Offline Deterministic MCP Cassette Replay & Transport Chaos Testing*](https://sinaestavi.com/lab/research/deterministic-mcp-cassette-replay-chaos/)
- **Architectural Deep Dive Podcast (EN / FA):** [English](https://sinaestavi.com/podcast/deterministic-mcp-cassette-replay-chaos/) · [Persian](https://sinaestavi.com/fa/podcast/deterministic-mcp-cassette-replay-chaos/)
- **Offline Architecture Briefing:** [`docs/architecture-study-guide.md`](./docs/architecture-study-guide.md)
- **Machine-Readable Agent Discovery:** [`SKILL.md`](./SKILL.md) · [`agents.json`](./agents.json) · [`llms.txt`](./llms.txt)

## Security & Contributing

- Report vulnerabilities privately via [`SECURITY.md`](./SECURITY.md) — critical for a secret-redacting proxy.
- See [`CONTRIBUTING.md`](./CONTRIBUTING.md) and [`CODE_OF_CONDUCT.md`](./CODE_OF_CONDUCT.md) for testing and pull request guidelines.

## License

MIT License. Copyright (c) 2026 Sina Estavi.
