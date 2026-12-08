# Changelog

All notable changes to `mcp-replay-ci` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-08

### Added
- Zero-runtime-dependency, offline TypeScript/Node (`>=22.13`) implementation of MCP cassette recording, deterministic replay, chaos fault injection, and CI verification.
- Default stable MCP protocol profile `2025-11-25` covering `stdio` newline-delimited JSON-RPC and Streamable HTTP (`initialize`, `notifications/initialized`, `Mcp-Session-Id`, standalone `GET` SSE, `Last-Event-ID` resume).
- Experimental draft protocol profile `--experimental-spec 2026-07-28` (`2026-07-28 draft as of 2026-12-08`) covering SEP-2567 (no `Mcp-Session-Id`), SEP-2575 (`server/discover`, `_meta` protocol/capability negotiation, `subscriptions/listen` stream-close cancellation), SEP-2243 (`Mcp-Method`, `Mcp-Name`, `x-mcp-header` RFC 9110 `1*tchar` + Base64 UTF-8 + `-32020 HeaderMismatch`), SEP-2322 (`resultType: "complete" | "input_required"`), and SEP-2549 (`ttlMs` & `cacheScope`).
- Pre-disk secret redactor enabled by default across HTTP headers, JSON-RPC bodies, and SSE frames including secrets split across consecutive SSE `data:` chunks.
- Six deterministic transport chaos faults: `sse-drop-mid-stream`, `sse-drop-after-tool-exec` (with server execution count / duplicate-execution CI guard), `session-404`, `ows-header`, `oauth-401` (with offline RFC 9728 metadata), and `slow-chunk`.
- CLI subcommands: `demo`, `record`, `replay`, `verify`, and `inspect`.
- Composite GitHub Action (`action.yml`), CI workflow (Node 22 + 24), and npm OIDC provenance release workflow.
