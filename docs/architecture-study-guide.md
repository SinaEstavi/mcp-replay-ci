Executive Briefing: mcp-replay-ci & MCP Transport Reliability

Executive Summary

This briefing examines mcp-replay-ci, an MIT-licensed, zero-runtime-dependency tool for Node.js (>=22.13) created by Sina Estavi (London, UK). It serves as an offline cassette recorder, replayer, pre-disk secret redactor, transport chaos fault injector, and CI verifier for the Model Context Protocol (MCP). The project passes 58/58 automated Node.js tests (node:test) and is currently distributed from source on main, with npm registry package publication (npx mcp-replay-ci) scheduled for the tagged v0.1.0 release.

The canonical lab hub is accessible at: https://sinaestavi.com/lab/mcp-replay-ci/

Protocol Architecture: Stable 2025-11-25 vs. Experimental 2026-07-28

mcp-replay-ci strictly delineates between the default stable profile and experimental draft specifications.

Default Stable Profile: 2025-11-25

stdio Transport: Newline-delimited (\n) JSON-RPC 2.0 framing, handling partial chunks, multi-byte UTF-8 reassembly, and transparent stderr passthrough to keep stdout framing uncorrupted.

Streamable HTTP Transport: Stateful handshake establishing Mcp-Session-Id, notifications/initialized (202 Accepted), DELETE teardown, application/json and text/event-stream (SSE) responses, standalone GET SSE streams, and Last-Event-ID resumption.

Session 404 Semantics: Dead or unrecognized Mcp-Session-Id headers return HTTP 404 Not Found. Compliant clients must discard the stale ID and re-initialize instead of looping retries.

Experimental Draft Profile: --experimental-spec 2026-07-28

Tagged explicitly in cassette headers as a draft as of 2026-12-08, implementing key experimental SEPs:

SEP-2567: Stateless transport disallowing Mcp-Session-Id for standard load balancer routing.

SEP-2575: server/discover, _meta capability negotiation, and subscriptions/listen POST SSE streams with stream-close cancellation.

SEP-2243: Metadata routing headers (Mcp-Method, Mcp-Name, x-mcp-header) with RFC 9110 1*tchar validation, Base64 UTF-8 whitespace checks, and JSON-RPC -32020 HeaderMismatch error enforcement.

SEP-2322: Multi-Round Tool Results (resultType: "complete" | "input_required").

SEP-2549: Response caching metadata validation (ttlMs, cacheScope).

Security: In-Memory Pre-Disk Secret Redaction

Redaction executes in memory before writing .mcpreplay.jsonl bytes to disk:

Target Scanning: Sanitizes HTTP headers (Authorization, Cookie, X-Api-Key, etc.), JSON-RPC request/response bodies (JWTs, sk-*, ghp_*, AWS AKIA*/ASIA*, PEM keys), and SSE payload frames. Protocol metadata (e.g., Mcp-Session-Id, progressToken) is preserved unless values match secret signatures.

Split-Chunk SSE Processing: Reassembles consecutive SSE data: frames and JSON text-leaf delta streams to eliminate secret leaks split across frame boundaries while maintaining valid JSON structure.

Fail-Closed Policy: Passing --allow-unredacted outputs a stderr warning and sets "redacted": false, causing mcp-replay-ci verify to fail by default.

Deterministic Transport Chaos Testing

mcp-replay-ci injects six reproducible transport fault modes:

Fault Mode | Parameter | Core Verification Target

sse-drop-mid-stream | maxDrops | Verifies stream recovery and client retry limits (maxRetries).

sse-drop-after-tool-exec | maxDrops | Evaluates non-idempotent tool safety (e.g., create_invoice). Dropping TCP after execution catches naive clients that trigger duplicate calls (executions > 1, CI FAIL) versus Last-Event-ID resuming clients (executions = 1, CI PASS).

session-404 | count | Ensures clients clear stale session IDs upon HTTP 404 and re-initialize without hang loops.

ows-header | count | Checks RFC 9110 leading/trailing whitespace rejection (-32020 HeaderMismatch) under --experimental-spec 2026-07-28.

oauth-401 | count | Tests offline HTTP 401 handling with RFC 9728 WWW-Authenticate Bearer challenges and local metadata endpoints.

slow-chunk | delayMs | Injects per-chunk latency to test client timeout enforcement.

Offline Token Budgeting & CI Integration

Token Estimation: Built-in, zero-dependency token estimation uses:

estimatedTokens(text)=text.length===0?0:max(1,⌈Buffer.byteLength(text,"utf8")/4⌉)

(Programmatic callers can supply a custom tokenCounter hook).

CI Verification: mcp-replay-ci verify checks secret redaction, enforces exact tool/method execution sequences (--expect-tools), flags breaking schema changes (--baseline), and enforces token limits.

GitHub Action: Integrates via a composite GitHub Action (uses: SinaEstavi/mcp-replay-ci@main), running directly from the repository source (version: "local") prior to npm package publishing.
