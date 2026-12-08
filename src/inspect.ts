import { readCassetteFile } from "./cassette.js";
import { extractJsonRpcInfo } from "./protocol.js";
import { estimateExchangeTokens } from "./tokens.js";
import type { Cassette, InspectSummary, TokenCounter } from "./types.js";

export function inspectCassette(
  cassette: Cassette,
  cassettePath: string,
  tokenCounter?: TokenCounter,
): InspectSummary {
  const methods: Record<string, number> = {};
  const tools: string[] = [];
  const faults: string[] = [];
  const errors: InspectSummary["errors"] = [];

  let sseFrameCount = 0;
  let totalEstimatedTokens = 0;
  let maxExchangeTokens = 0;
  let totalLatencyMs = 0;

  for (const ex of cassette.exchanges) {
    const methodKey = ex.method ?? ex.httpMethod ?? "unknown";
    methods[methodKey] = (methods[methodKey] ?? 0) + 1;

    if (ex.method === "tools/call" && ex.toolName) {
      tools.push(ex.toolName);
    }
    if (ex.faultInjected) {
      faults.push(`${ex.id}:${ex.faultInjected}`);
    }
    if (ex.sseFrames) {
      sseFrameCount += ex.sseFrames.length;
    }

    const tokens = estimateExchangeTokens(ex, tokenCounter);
    totalEstimatedTokens += tokens;
    if (tokens > maxExchangeTokens) {
      maxExchangeTokens = tokens;
    }
    totalLatencyMs += ex.latencyMs;

    const seenErrors = new Set<string>();
    const resInfo = extractJsonRpcInfo(ex.response);
    if (resInfo.error) {
      const sig = `${resInfo.error.code}:${resInfo.error.message}`;
      seenErrors.add(sig);
      errors.push({
        exchangeId: ex.id,
        code: resInfo.error.code,
        message: resInfo.error.message,
      });
    }
    if (ex.sseFrames) {
      for (const frame of ex.sseFrames) {
        const trimmed = frame.data.trim();
        if (!trimmed.startsWith("{")) continue;
        try {
          const parsed = JSON.parse(trimmed);
          const frameInfo = extractJsonRpcInfo(parsed);
          if (frameInfo.error) {
            const sig = `${frameInfo.error.code}:${frameInfo.error.message}`;
            if (!seenErrors.has(sig)) {
              seenErrors.add(sig);
              errors.push({
                exchangeId: ex.id,
                code: frameInfo.error.code,
                message: frameInfo.error.message,
              });
            }
          }
        } catch {
          // non-JSON frame
        }
      }
    }
  }

  return {
    cassettePath,
    format: cassette.header.format,
    formatVersion: cassette.header.formatVersion,
    protocolProfile: cassette.header.protocolProfile,
    specSnapshot: cassette.header.specSnapshot,
    transport: cassette.header.transport,
    redacted: cassette.header.redacted,
    redactionCount: cassette.header.redactionCount,
    exchangeCount: cassette.exchanges.length,
    sseFrameCount,
    totalEstimatedTokens,
    maxExchangeTokens,
    totalLatencyMs,
    methods,
    tools,
    faults,
    errors,
  };
}

export function inspectCassetteFile(
  cassettePath: string,
  tokenCounter?: TokenCounter,
): InspectSummary {
  const cassette = readCassetteFile(cassettePath);
  return inspectCassette(cassette, cassettePath, tokenCounter);
}

export function formatInspectSummary(
  summary: InspectSummary,
  format: "text" | "json" = "text",
): string {
  if (format === "json") {
    return JSON.stringify(summary, null, 2);
  }

  const methodLines = Object.entries(summary.methods)
    .map(([k, v]) => `${k}=${v}`)
    .join(", ");

  const lines = [
    `Cassette:     ${summary.cassettePath}`,
    `Format:       ${summary.format} v${summary.formatVersion}`,
    `Profile:      ${summary.specSnapshot}`,
    `Transport:    ${summary.transport}`,
    `Redacted:     ${summary.redacted ? "yes" : "NO"} (${summary.redactionCount} redactions)`,
    `Exchanges:    ${summary.exchangeCount} (${summary.sseFrameCount} SSE frames)`,
    `Methods:      ${methodLines || "(none)"}`,
    `Tools:        ${summary.tools.length > 0 ? summary.tools.join(" -> ") : "(none)"}`,
    `Faults:       ${summary.faults.length > 0 ? summary.faults.join(", ") : "(none)"}`,
    `Errors:       ${summary.errors.length}`,
    `Tokens (est): total=${summary.totalEstimatedTokens}, max_response=${summary.maxExchangeTokens}`,
    `Latency:      ${summary.totalLatencyMs}ms total`,
  ];

  return lines.join("\n");
}
