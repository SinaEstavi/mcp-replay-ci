# Changelog

All notable changes to `mcp-replay-ci` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- Hardened `.github/workflows/release.yml` with SHA-pinned actions, `environment: npm`, `npm >= 11.5.1` OIDC Trusted Publishing guard, `< 120 KB` & no-image tarball guard, and automatic `gh release create`.
- Added GitHub Actions Marketplace `branding:` (`repeat`, `purple`) to `action.yml`.
- Qualified experimental `--experimental-spec 2026-07-28` SEP draft-tracking assumptions and split-SSE pattern-redaction boundaries in `README.md`, `SKILL.md`, and `docs/architecture-study-guide.md`.
- Updated `README.md` with live `node dist/cli.js demo` output, capability comparison table, and explicit cross-links to `caserig` and `model-abi-diff`.

### Added

- Security, community, and agent-discovery files: `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `CITATION.cff`, `agents.json`, `llms.txt`, `.github/ISSUE_TEMPLATE/{bug_report.yml,config.yml}`, `.github/dependabot.yml`, and `.github/FUNDING.yml`.

## [0.1.0] - 2026-12-08

### Added
- Zero-runtime-dependency, offline TypeScript/Node (`>=22.13`) implementation of MCP cassette recording, deterministic replay, chaos fault injection, and CI verification.
- Default stable MCP protocol profile `2025-11-25` covering `stdio` newline-delimited JSON-RPC and Streamable HTTP (`initialize`, `notifications/initialized`, optional `Mcp-Session-Id`, standalone `GET` SSE, optional `Last-Event-ID` resume).
- Opt-in experimental draft-tracking profile `--experimental-spec 2026-07-28` (`2026-07-28 draft as of 2026-12-08`, capturing draft SEP concepts `SEP-2567`, `SEP-2575`, `SEP-2243`, `SEP-2322`, and `SEP-2549`; draft snapshot subject to divergence from later MCP revisions).
- Pre-disk secret redactor enabled by default across HTTP headers, JSON-RPC bodies, and SSE frames including known-pattern secrets split across consecutive SSE `data:` chunks.
- Six deterministic transport chaos faults: `sse-drop-mid-stream`, `sse-drop-after-tool-exec` (with server execution count / duplicate-execution CI guard), `session-404`, `ows-header`, `oauth-401` (with offline RFC 9728 metadata), and `slow-chunk`.
- CLI subcommands: `demo`, `record`, `replay`, `verify`, and `inspect`.
- Composite GitHub Action (`action.yml`), CI workflow (Node 22 + 24), and npm OIDC provenance release workflow.
