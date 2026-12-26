---
name: mcp-replay-ci
description: Deterministic MCP Streamable-HTTP and stdio cassette recorder, offline replayer, pre-disk secret redactor, and transport chaos CI verifier for Node.js >= 22.13.
license: MIT
---

# mcp-replay-ci Agent Skill

## Purpose
Record, redact, deterministically replay, and chaos-test Model Context Protocol (MCP) servers over `stdio` and Streamable-HTTP (`2025-11-25` stable profile and opt-in draft snapshot `--experimental-spec 2026-07-28`) in CI with zero third-party runtime dependencies and zero live API keys.

## Core Commands

```bash
# Self-contained <2s localhost demo (zero API keys, 127.0.0.1)
mcp-replay-ci demo

# Record a redacted .mcpreplay.jsonl cassette (pre-disk redaction ON by default)
mcp-replay-ci record --target http://127.0.0.1:8080/mcp --out ./cassettes/flow.mcpreplay.jsonl
mcp-replay-ci record --stdio --out ./cassettes/stdio.mcpreplay.jsonl -- node my-mcp-server.js

# Deterministically replay offline with transport chaos fault injection
mcp-replay-ci replay ./cassettes/flow.mcpreplay.jsonl --port 8787 --fault sse-drop-after-tool-exec
mcp-replay-ci replay ./cassettes/flow.mcpreplay.jsonl --port 8787 --fault session-404
mcp-replay-ci replay ./cassettes/flow.mcpreplay.jsonl --port 8787 --fault ows-header --experimental-spec 2026-07-28

# Offline CI verification (redaction, tool sequence, token ceilings, idempotency) & summary
mcp-replay-ci verify ./cassettes/flow.mcpreplay.jsonl --expect-tools create_invoice --max-total-tokens 1024
mcp-replay-ci inspect ./cassettes/flow.mcpreplay.jsonl
```

## Verified Chaos Fault Modes (`--fault <name[:param]>`)
- `sse-drop-after-tool-exec`: executes `tools/call` on the server, caches the result under an SSE event ID, drops TCP before delivery, and verifies `Last-Event-ID` resume prevents duplicate execution (`executions === 1`).
- `sse-drop-mid-stream`: drops SSE mid-response to test retry exhaustion and stream recovery.
- `session-404`: injects HTTP `404` on an active `Mcp-Session-Id` to verify stale-session cleanup and clean re-initialization.
- `ows-header`: under `record`, injects malformed `Mcp-Name` / `x-mcp-header` toward the upstream server; under `replay`, returns JSON-RPC `-32020 HeaderMismatch` on the first request (intended for the experimental `2026-07-28` draft snapshot).
- `oauth-401`: injects HTTP `401` with RFC 9728 `WWW-Authenticate` Bearer `resource_metadata` challenge and serves local `/.well-known/oauth-protected-resource` offline.
- `slow-chunk`: injects deterministic per-chunk latency (`delayMs`) to verify client timeout enforcement.

## Guarantees
- Zero runtime dependencies (Node.js `>=22.13` built-ins only), zero telemetry, offline replay by default.
- Pre-disk secret scrubbing spans HTTP headers, JSON-RPC bodies, and known-pattern secrets split across consecutive SSE `data:` frames.
- Source & MIT license: https://github.com/SinaEstavi/mcp-replay-ci
- Companion Suite & Research: https://github.com/SinaEstavi/caserig · https://sinaestavi.com/lab/mcp-replay-ci/
