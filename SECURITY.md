# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.1.x` (latest) | Yes |
| Earlier snapshots | No — upgrade to latest release |

## Reporting a Vulnerability

**Do NOT open a public GitHub issue, PR, or discussion for suspected security vulnerabilities** (especially redaction bypasses, proxy header/SSRF bugs, or GitHub Actions annotation injection).

1. Preferred: use **GitHub Private Vulnerability Reporting** via the repository's **Security -> Advisories -> Report a vulnerability** tab.
2. Fallback: email `hello@sinaestavi.com` with subject `[SECURITY] mcp-replay-ci` containing only a minimal synthetic reproduction (never real API keys, bearer tokens, private cassettes, or customer data).

We acknowledge reports within `72` hours and coordinate disclosure before publishing a fix and regression test.

## Security Guarantees & Trust Boundary

Because `mcp-replay-ci` acts as a local recording proxy and secret-redacting cassette tool, its security boundaries are explicit:

- **Offline replay/verify & zero telemetry:** zero runtime dependencies, zero telemetry, zero update pings. Outbound traffic occurs **only** to the `--target` URL you explicitly pass to `record` (never during `demo`, `replay`, `verify`, or `inspect`).
- **Loopback binding by default:** HTTP recording proxies and replay servers bind to `127.0.0.1` by default. Do not bind to `0.0.0.0` on untrusted networks.
- **In-memory pre-disk redaction (ON by default):** `CassetteRecorder` scrubs configured HTTP headers, JSON-RPC bodies, and SSE frames (including known-pattern secrets split across consecutive SSE `data:` chunks) in memory before writing `.mcpreplay.jsonl` to disk.
- **Redaction boundary (non-claim):** pattern- and key-name-based redaction cannot guarantee detection of arbitrary unlabelled strings (for example, a plain password with no key name or recognizable token prefix split across raw text frames). Always record against synthetic/test credentials and inspect cassettes before committing them to Git.
- **Fail-closed verification:** `--allow-unredacted` prints a warning to `stderr` and writes `"redacted": false` in the cassette header, causing `mcp-replay-ci verify` to fail by default. GitHub Actions annotation output (`--format github`) escapes workflow-command control characters.
- **No shell execution for `stdio`:** `stdio` recording spawns the target command directly without invoking a shell and does not persist child process arguments into cassette files.
