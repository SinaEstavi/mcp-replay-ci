import type { CassetteExchange, TokenCounter } from "./types.js";

/**
 * Deterministic, zero-dependency token estimator.
 *
 * Uses `Math.ceil(Buffer.byteLength(text, "utf8") / 4)` for non-empty strings
 * (0 for empty strings). Callers needing model-specific BPE counts can pass a
 * custom `TokenCounter` function via the programmatic API.
 */
export function defaultTokenCounter(text: string): number {
  if (text.length === 0) {
    return 0;
  }
  const bytes = Buffer.byteLength(text, "utf8");
  return Math.max(1, Math.ceil(bytes / 4));
}

export function estimatePayloadTokens(
  value: unknown,
  counter: TokenCounter = defaultTokenCounter,
): number {
  if (value === undefined || value === null) {
    return 0;
  }
  if (typeof value === "string") {
    return counter(value);
  }
  try {
    return counter(JSON.stringify(value));
  } catch {
    return counter(String(value));
  }
}

export function estimateExchangeTokens(
  exchange: Pick<CassetteExchange, "response" | "sseFrames">,
  counter: TokenCounter = defaultTokenCounter,
): number {
  if (exchange.sseFrames && exchange.sseFrames.length > 0) {
    let total = 0;
    for (const frame of exchange.sseFrames) {
      total += counter(frame.data);
    }
    return total;
  }
  return estimatePayloadTokens(exchange.response, counter);
}
