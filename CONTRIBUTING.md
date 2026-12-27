# Contributing to `mcp-replay-ci`

Thank you for contributing to `mcp-replay-ci`.

## Development Setup

Requires Node.js `>=22.13.0` (`0` runtime dependencies).

```bash
npm ci
npm run typecheck
npm test
npm run demo
```

## Guidelines

1. **Zero runtime dependencies:** keep all runtime code in `src/` strictly on Node.js built-in modules (`node:*`).
2. **Synthetic credentials only:** every redaction and chaos test must use obviously fake, non-functional synthetic tokens (never real keys, cookies, or live session exports).
3. **Preserve pre-disk redaction & fail-closed guarantees:** any change to `src/proxy.ts`, `src/stdio.ts`, `src/redact.ts`, or `src/verify.ts` must keep pre-disk redaction enabled by default, escape untrusted fields in `--format github`, and include regression tests in `tests/`.
4. **Honest protocol labeling:** keep stable `2025-11-25` behavior strictly separated from opt-in `--experimental-spec` draft profiles.

## Pull Request Checklist

- Confirm `npm run typecheck`, `npm test`, and `npm run demo` pass with `0` failures.
- Keep `package.json` `"files"` free of binary images (tarball must stay `< 120 KB`).
- Report redaction bypasses or other vulnerabilities privately via [`SECURITY.md`](./SECURITY.md).
