import {
  DEFAULT_PROTOCOL_PROFILE,
  SPEC_SNAPSHOTS,
  type CassetteExchange,
  type JsonRpcError,
  type ProtocolProfile,
} from "./types.js";

export const HEADER_MISMATCH_ERROR_CODE = -32020;

export const META_PROTOCOL_VERSION = "io.modelcontextprotocol/protocolVersion";
export const META_CLIENT_CAPABILITIES = "io.modelcontextprotocol/clientCapabilities";

export const VALID_MRTR_RESULT_TYPES = new Set(["complete", "input_required"]);
export const VALID_CACHE_SCOPES = new Set([
  "none",
  "client",
  "user",
  "session",
  "shared",
  "global",
]);

/** RFC 9110 Section 5.6.2 token character (`1*tchar`). */
export const RFC9110_TCHAR_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;

const STRICT_BASE64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const RFC2047_B64_RE = /^=\?UTF-8\?B\?(.*)\?=$/i;
const PREFIX_B64_RE = /^base64:(.*)$/i;
const LEADING_OR_TRAILING_WS_RE = /^[\t \r\n]|[\t \r\n]$/;

const utf8StrictDecoder = new TextDecoder("utf-8", { fatal: true });

export function parseProtocolProfile(value?: string): ProtocolProfile {
  if (!value || value === "2025-11-25") {
    return "2025-11-25";
  }
  if (value === "2026-07-28") {
    return "2026-07-28";
  }
  throw new Error(
    `Unsupported protocol profile "${value}". Supported profiles: 2025-11-25 (stable), 2026-07-28 (experimental draft).`,
  );
}

export function getSpecSnapshot(
  profile: ProtocolProfile = DEFAULT_PROTOCOL_PROFILE,
): string {
  return SPEC_SNAPSHOTS[profile];
}

export function isValidRfc9110Token(value: string): boolean {
  return value.length > 0 && RFC9110_TCHAR_RE.test(value);
}

/**
 * Encodes an MCP routing header value per SEP-2243:
 * pure RFC 9110 `1*tchar` tokens are emitted raw; values with whitespace or
 * non-tchar / non-ASCII UTF-8 bytes are Base64-encoded with `base64:` prefix.
 */
export function encodeMcpHeaderValue(value: string): string {
  if (isValidRfc9110Token(value)) {
    return value;
  }
  return `base64:${Buffer.from(value, "utf8").toString("base64")}`;
}

export type DecodedHeaderResult =
  | { ok: true; value: string; encoding: "tchar" | "base64" }
  | { ok: false; reason: string };

/**
 * Decodes and validates an MCP routing header value (`Mcp-Method`, `Mcp-Name`, `x-mcp-header`).
 * Rejects unencoded OWS / non-tchar characters and malformed Base64 / UTF-8.
 */
export function decodeMcpHeaderValue(raw: string): DecodedHeaderResult {
  if (raw.length === 0) {
    return { ok: false, reason: "empty-header-value" };
  }

  const rfc2047Match = RFC2047_B64_RE.exec(raw);
  const prefixMatch = PREFIX_B64_RE.exec(raw);
  const b64Payload = rfc2047Match?.[1] ?? prefixMatch?.[1];

  if (b64Payload !== undefined) {
    if (b64Payload.length === 0 || !STRICT_BASE64_RE.test(b64Payload)) {
      return { ok: false, reason: "invalid-base64" };
    }
    const bytes = Buffer.from(b64Payload, "base64");
    try {
      const decoded = utf8StrictDecoder.decode(bytes);
      return { ok: true, value: decoded, encoding: "base64" };
    } catch {
      return { ok: false, reason: "invalid-utf8" };
    }
  }

  if (LEADING_OR_TRAILING_WS_RE.test(raw)) {
    return { ok: false, reason: "ows-whitespace-violation" };
  }

  if (!isValidRfc9110Token(raw)) {
    return { ok: false, reason: "invalid-rfc9110-tchar" };
  }

  return { ok: true, value: raw, encoding: "tchar" };
}

export interface HeaderValidationResult {
  valid: boolean;
  error?: JsonRpcError;
}

function getHeaderValuesCaseInsensitive(
  headers: Record<string, string | string[] | undefined>,
  name: string,
): string[] {
  const lower = name.toLowerCase();
  const values: string[] = [];
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === lower && v !== undefined) {
      if (Array.isArray(v)) {
        values.push(...v);
      } else {
        values.push(v);
      }
    }
  }
  return values;
}

function getHeaderCaseInsensitive(
  headers: Record<string, string | string[] | undefined>,
  name: string,
): string | undefined {
  return getHeaderValuesCaseInsensitive(headers, name)[0];
}

export interface ExtractedRpcInfo {
  id: string | number | null | undefined;
  method: string | undefined;
  toolName: string | undefined;
  isNotification: boolean;
  isRequest: boolean;
  isResponse: boolean;
  error: JsonRpcError | undefined;
  meta: Record<string, unknown> | undefined;
}

export function extractJsonRpcInfo(body: unknown): ExtractedRpcInfo {
  if (body === null || body === undefined || typeof body !== "object" || Array.isArray(body)) {
    return {
      id: undefined,
      method: undefined,
      toolName: undefined,
      isNotification: false,
      isRequest: false,
      isResponse: false,
      error: undefined,
      meta: undefined,
    };
  }
  const msg = body as Record<string, unknown>;
  const method = typeof msg.method === "string" ? msg.method : undefined;
  const hasId = Object.prototype.hasOwnProperty.call(msg, "id") && msg.id !== undefined;
  const id =
    typeof msg.id === "string" || typeof msg.id === "number" || msg.id === null
      ? msg.id
      : undefined;

  let toolName: string | undefined;
  let meta: Record<string, unknown> | undefined;
  if (msg.params !== null && typeof msg.params === "object" && !Array.isArray(msg.params)) {
    const params = msg.params as Record<string, unknown>;
    if (typeof params.name === "string") {
      toolName = params.name;
    }
    if (params._meta !== null && typeof params._meta === "object" && !Array.isArray(params._meta)) {
      meta = params._meta as Record<string, unknown>;
    }
  }
  if (!meta && msg._meta !== null && typeof msg._meta === "object" && !Array.isArray(msg._meta)) {
    meta = msg._meta as Record<string, unknown>;
  }

  let error: JsonRpcError | undefined;
  if (msg.error !== null && typeof msg.error === "object" && !Array.isArray(msg.error)) {
    const errObj = msg.error as Record<string, unknown>;
    if (typeof errObj.code === "number" && typeof errObj.message === "string") {
      error = {
        code: errObj.code,
        message: errObj.message,
        ...(Object.prototype.hasOwnProperty.call(errObj, "data") ? { data: errObj.data } : {}),
      };
    }
  }

  return {
    id,
    method,
    toolName,
    isNotification: method !== undefined && !hasId,
    isRequest: method !== undefined && hasId,
    isResponse:
      method === undefined &&
      (Object.prototype.hasOwnProperty.call(msg, "result") || error !== undefined),
    error,
    meta,
  };
}

function makeHeaderMismatchError(
  header: string,
  reason: string,
  actual: string,
  expected?: string,
): JsonRpcError {
  return {
    code: HEADER_MISMATCH_ERROR_CODE,
    message: "HeaderMismatch",
    data: {
      header,
      reason,
      actual,
      ...(expected !== undefined ? { expected } : {}),
    },
  };
}

/**
 * Validates SEP-2243 routing headers (`Mcp-Method`, `Mcp-Name`, `x-mcp-header`)
 * against RFC 9110 `1*tchar` / Base64 UTF-8 rules and the JSON-RPC body.
 * Returns JSON-RPC `-32020 HeaderMismatch` on violation.
 */
export function validateMcpRoutingHeaders(
  headers: Record<string, string | string[] | undefined>,
  rpcBody: unknown,
): HeaderValidationResult {
  const info = extractJsonRpcInfo(rpcBody);

  const rawMethods = getHeaderValuesCaseInsensitive(headers, "Mcp-Method");
  for (const rawMethod of rawMethods) {
    const decoded = decodeMcpHeaderValue(rawMethod);
    if (!decoded.ok) {
      return {
        valid: false,
        error: makeHeaderMismatchError("Mcp-Method", decoded.reason, rawMethod, info.method),
      };
    }
    if (info.method !== undefined && decoded.value !== info.method) {
      const reason =
        decoded.value.trim() === info.method
          ? "ows-whitespace-violation"
          : "method-mismatch";
      return {
        valid: false,
        error: makeHeaderMismatchError("Mcp-Method", reason, decoded.value, info.method),
      };
    }
    if (
      info.method === undefined &&
      decoded.encoding === "base64" &&
      LEADING_OR_TRAILING_WS_RE.test(decoded.value)
    ) {
      return {
        valid: false,
        error: makeHeaderMismatchError("Mcp-Method", "ows-whitespace-violation", decoded.value),
      };
    }
  }

  const rawNames = getHeaderValuesCaseInsensitive(headers, "Mcp-Name");
  for (const rawName of rawNames) {
    const decoded = decodeMcpHeaderValue(rawName);
    if (!decoded.ok) {
      return {
        valid: false,
        error: makeHeaderMismatchError("Mcp-Name", decoded.reason, rawName, info.toolName),
      };
    }
    if (info.toolName !== undefined && decoded.value !== info.toolName) {
      const reason =
        decoded.value.trim() === info.toolName
          ? "ows-whitespace-violation"
          : "name-mismatch";
      return {
        valid: false,
        error: makeHeaderMismatchError("Mcp-Name", reason, decoded.value, info.toolName),
      };
    }
    if (
      info.toolName === undefined &&
      decoded.encoding === "base64" &&
      LEADING_OR_TRAILING_WS_RE.test(decoded.value)
    ) {
      return {
        valid: false,
        error: makeHeaderMismatchError("Mcp-Name", "ows-whitespace-violation", decoded.value),
      };
    }
  }

  const rawCustoms = getHeaderValuesCaseInsensitive(headers, "x-mcp-header");
  for (const rawCustom of rawCustoms) {
    const decoded = decodeMcpHeaderValue(rawCustom);
    if (!decoded.ok) {
      return {
        valid: false,
        error: makeHeaderMismatchError("x-mcp-header", decoded.reason, rawCustom),
      };
    }
    if (decoded.encoding === "base64" && LEADING_OR_TRAILING_WS_RE.test(decoded.value)) {
      return {
        valid: false,
        error: makeHeaderMismatchError("x-mcp-header", "ows-whitespace-violation", decoded.value),
      };
    }
  }

  return { valid: true };
}

export interface ProtocolCheckIssue {
  severity: "error" | "warning";
  code: string;
  message: string;
}

function getResultObject(response: unknown): Record<string, unknown> | undefined {
  if (response === null || response === undefined || typeof response !== "object" || Array.isArray(response)) {
    return undefined;
  }
  const msg = response as Record<string, unknown>;
  if (msg.result !== null && typeof msg.result === "object" && !Array.isArray(msg.result)) {
    return msg.result as Record<string, unknown>;
  }
  return undefined;
}

function getEffectiveExchangeResponse(exchange: CassetteExchange): unknown {
  if (exchange.response !== undefined) {
    return exchange.response;
  }
  if (exchange.sseFrames) {
    for (let i = exchange.sseFrames.length - 1; i >= 0; i--) {
      const data = exchange.sseFrames[i]!.data.trim();
      if (!data.startsWith("{")) continue;
      try {
        const parsed = JSON.parse(data) as Record<string, unknown>;
        if (
          Object.prototype.hasOwnProperty.call(parsed, "result") ||
          Object.prototype.hasOwnProperty.call(parsed, "error")
        ) {
          return parsed;
        }
      } catch {
        // non-JSON SSE frame
      }
    }
  }
  return undefined;
}

/**
 * Checks a recorded exchange for conformance with its declared MCP protocol profile.
 */
export function validateExchangeProtocol(exchange: CassetteExchange): ProtocolCheckIssue[] {
  const issues: ProtocolCheckIssue[] = [];
  const reqHeaders = exchange.headers ?? {};
  const resHeaders = exchange.responseHeaders ?? {};
  const reqInfo = extractJsonRpcInfo(exchange.request);
  const effectiveResponse = getEffectiveExchangeResponse(exchange);
  const resInfo = extractJsonRpcInfo(effectiveResponse);

  if (exchange.protocolProfile === "2025-11-25") {
    if (
      exchange.transport === "streamable-http" &&
      exchange.method === "initialize" &&
      exchange.status === 200
    ) {
      const sessionId = getHeaderCaseInsensitive(resHeaders, "Mcp-Session-Id");
      if (!sessionId) {
        issues.push({
          severity: "warning",
          code: "mcp-2025-missing-session-id",
          message: `Exchange ${exchange.id}: 2025-11-25 initialize response did not include Mcp-Session-Id header.`,
        });
      }
    }
    return issues;
  }

  // Experimental profile: 2026-07-28 draft as of 2026-12-08
  // SEP-2567: Mcp-Session-Id must not be used
  if (getHeaderCaseInsensitive(reqHeaders, "Mcp-Session-Id") !== undefined) {
    issues.push({
      severity: "error",
      code: "sep-2567-session-header-forbidden",
      message: `Exchange ${exchange.id}: Mcp-Session-Id request header is disallowed under 2026-07-28 (SEP-2567).`,
    });
  }
  if (getHeaderCaseInsensitive(resHeaders, "Mcp-Session-Id") !== undefined) {
    issues.push({
      severity: "error",
      code: "sep-2567-session-header-forbidden",
      message: `Exchange ${exchange.id}: Mcp-Session-Id response header is disallowed under 2026-07-28 (SEP-2567).`,
    });
  }

  // SEP-2575: Validate _meta negotiation fields when present
  if (reqInfo.meta) {
    if (
      Object.prototype.hasOwnProperty.call(reqInfo.meta, META_PROTOCOL_VERSION) &&
      typeof reqInfo.meta[META_PROTOCOL_VERSION] !== "string"
    ) {
      issues.push({
        severity: "error",
        code: "sep-2575-invalid-meta-version",
        message: `Exchange ${exchange.id}: _meta["${META_PROTOCOL_VERSION}"] must be a string.`,
      });
    }
    if (
      Object.prototype.hasOwnProperty.call(reqInfo.meta, META_CLIENT_CAPABILITIES) &&
      (reqInfo.meta[META_CLIENT_CAPABILITIES] === null ||
        typeof reqInfo.meta[META_CLIENT_CAPABILITIES] !== "object" ||
        Array.isArray(reqInfo.meta[META_CLIENT_CAPABILITIES]))
    ) {
      issues.push({
        severity: "error",
        code: "sep-2575-invalid-meta-capabilities",
        message: `Exchange ${exchange.id}: _meta["${META_CLIENT_CAPABILITIES}"] must be an object.`,
      });
    }
  }

  // SEP-2243: Routing headers validation (unless server already rejected with -32020)
  if (exchange.transport === "streamable-http" && exchange.request !== undefined) {
    const headerValidation = validateMcpRoutingHeaders(reqHeaders, exchange.request);
    if (!headerValidation.valid && resInfo.error?.code !== HEADER_MISMATCH_ERROR_CODE) {
      issues.push({
        severity: "error",
        code: "sep-2243-unhandled-header-mismatch",
        message: `Exchange ${exchange.id}: SEP-2243 routing header mismatch was not rejected with -32020 (${headerValidation.error?.message}).`,
      });
    }
  }

  // SEP-2322 (MRTR resultType) & SEP-2549 (ttlMs & cacheScope)
  const resultObj = getResultObject(effectiveResponse);
  if (resultObj) {
    const resultMeta =
      resultObj._meta !== null && typeof resultObj._meta === "object" && !Array.isArray(resultObj._meta)
        ? (resultObj._meta as Record<string, unknown>)
        : undefined;

    const resultType = resultObj.resultType ?? resultMeta?.resultType;
    if (resultType !== undefined) {
      if (typeof resultType !== "string" || !VALID_MRTR_RESULT_TYPES.has(resultType)) {
        issues.push({
          severity: "error",
          code: "sep-2322-invalid-result-type",
          message: `Exchange ${exchange.id}: Invalid SEP-2322 resultType "${String(resultType)}". Expected "complete" or "input_required".`,
        });
      }
    }

    const ttlMs = resultObj.ttlMs ?? resultMeta?.ttlMs;
    if (ttlMs !== undefined) {
      if (typeof ttlMs !== "number" || !Number.isInteger(ttlMs) || ttlMs < 0) {
        issues.push({
          severity: "error",
          code: "sep-2549-invalid-ttl",
          message: `Exchange ${exchange.id}: Invalid SEP-2549 ttlMs "${String(ttlMs)}". Expected non-negative integer.`,
        });
      }
    }

    const cacheScope = resultObj.cacheScope ?? resultMeta?.cacheScope;
    if (cacheScope !== undefined) {
      if (typeof cacheScope !== "string" || !VALID_CACHE_SCOPES.has(cacheScope)) {
        issues.push({
          severity: "error",
          code: "sep-2549-invalid-cache-scope",
          message: `Exchange ${exchange.id}: Invalid SEP-2549 cacheScope "${String(cacheScope)}".`,
        });
      }
    }
  }

  return issues;
}
