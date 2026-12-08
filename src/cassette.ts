import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { getSpecSnapshot } from "./protocol.js";
import {
  redactCassetteMetadata,
  redactExchange,
  warnUnredactedEnabled,
} from "./redact.js";
import { estimateExchangeTokens } from "./tokens.js";
import {
  DEFAULT_PROTOCOL_PROFILE,
  TOOL_VERSION,
  type Cassette,
  type CassetteExchange,
  type CassetteHeader,
  type ProtocolProfile,
  type RedactionOptions,
  type TokenCounter,
  type TransportKind,
} from "./types.js";

export interface CreateHeaderOptions {
  protocolProfile?: ProtocolProfile;
  transport?: TransportKind;
  allowUnredacted?: boolean;
  metadata?: Record<string, unknown>;
}

export function createCassetteHeader(
  options: CreateHeaderOptions = {},
): CassetteHeader {
  const protocolProfile = options.protocolProfile ?? DEFAULT_PROTOCOL_PROFILE;
  return {
    type: "header",
    format: "mcp-replay-ci/cassette",
    formatVersion: 1,
    createdAt: new Date().toISOString(),
    protocolProfile,
    specSnapshot: getSpecSnapshot(protocolProfile),
    transport: options.transport ?? "streamable-http",
    redacted: !options.allowUnredacted,
    redactionCount: 0,
    toolVersion: TOOL_VERSION,
    ...(options.metadata ? { metadata: options.metadata } : {}),
  };
}

export interface SerializeCassetteOptions {
  redaction?: RedactionOptions;
  tokenCounter?: TokenCounter;
}

export function serializeCassette(
  cassette: Cassette,
  options: SerializeCassetteOptions = {},
): { jsonl: string; redactionCount: number; cassette: Cassette } {
  const allowUnredacted = Boolean(options.redaction?.allowUnredacted);
  let totalRedactions = 0;

  const processedExchanges: CassetteExchange[] = cassette.exchanges.map((ex, idx) => {
    const normalized: CassetteExchange = {
      ...ex,
      type: "exchange",
      seq: ex.seq || idx + 1,
      id: ex.id || `ex-${String(idx + 1).padStart(4, "0")}`,
    };
    const res = redactExchange(normalized, options.redaction);
    totalRedactions += res.redactions;
    const finalEx = res.value;
    if (finalEx.estimatedTokens <= 0 || res.redactions > 0) {
      finalEx.estimatedTokens = estimateExchangeTokens(finalEx, options.tokenCounter);
    }
    return finalEx;
  });

  const metaRes = redactCassetteMetadata(cassette.header.metadata, options.redaction);
  totalRedactions += metaRes.redactions;

  const header: CassetteHeader = {
    ...cassette.header,
    type: "header",
    format: "mcp-replay-ci/cassette",
    formatVersion: 1,
    specSnapshot: cassette.header.specSnapshot || getSpecSnapshot(cassette.header.protocolProfile),
    redacted: allowUnredacted ? false : cassette.header.redacted !== false,
    redactionCount: allowUnredacted
      ? cassette.header.redactionCount
      : Math.max(cassette.header.redactionCount, totalRedactions),
    toolVersion: cassette.header.toolVersion || TOOL_VERSION,
    ...(metaRes.value !== undefined ? { metadata: metaRes.value } : {}),
  };

  const lines = [
    JSON.stringify(header),
    ...processedExchanges.map((ex) => JSON.stringify(ex)),
  ];

  return {
    jsonl: `${lines.join("\n")}\n`,
    redactionCount: totalRedactions,
    cassette: { header, exchanges: processedExchanges },
  };
}

export function writeCassetteFile(
  filePath: string,
  cassette: Cassette,
  options: SerializeCassetteOptions = {},
): { redactionCount: number; cassette: Cassette } {
  if (options.redaction?.allowUnredacted) {
    warnUnredactedEnabled();
  }
  const { jsonl, redactionCount, cassette: finalized } = serializeCassette(cassette, options);
  mkdirSync(dirname(filePath), { recursive: true });
  writeFileSync(filePath, jsonl, "utf8");
  return { redactionCount, cassette: finalized };
}

export function parseCassetteJsonl(content: string, sourceLabel = "<memory>"): Cassette {
  const rawLines = content.split(/\r?\n/);
  let header: CassetteHeader | null = null;
  const exchanges: CassetteExchange[] = [];

  for (let i = 0; i < rawLines.length; i++) {
    const lineNum = i + 1;
    const trimmed = rawLines[i]!.trim();
    if (trimmed === "") {
      continue;
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(trimmed);
    } catch (err) {
      throw new Error(
        `Malformed JSON at ${sourceLabel}:${lineNum}: ${err instanceof Error ? err.message : String(err)}`,
      );
    }

    if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new Error(`Expected JSON object at ${sourceLabel}:${lineNum}.`);
    }

    const record = parsed as Record<string, unknown>;
    if (!header) {
      if (record.type !== "header" || record.format !== "mcp-replay-ci/cassette") {
        throw new Error(
          `Expected mcp-replay-ci/cassette header record at ${sourceLabel}:${lineNum}.`,
        );
      }
      if (record.formatVersion !== 1) {
        throw new Error(
          `Unsupported cassette formatVersion "${String(record.formatVersion)}" at ${sourceLabel}:${lineNum}.`,
        );
      }
      header = record as unknown as CassetteHeader;
      continue;
    }

    if (record.type !== "exchange") {
      throw new Error(
        `Unexpected record type "${String(record.type)}" at ${sourceLabel}:${lineNum}; expected "exchange".`,
      );
    }
    exchanges.push(record as unknown as CassetteExchange);
  }

  if (!header) {
    throw new Error(`Cassette ${sourceLabel} is empty or missing header record.`);
  }

  return { header, exchanges };
}

export function readCassetteFile(filePath: string): Cassette {
  const content = readFileSync(filePath, "utf8");
  return parseCassetteJsonl(content, filePath);
}

/**
 * Incremental cassette recorder that redacts EVERY exchange in memory before
 * any byte is written to disk.
 */
export class CassetteRecorder {
  private readonly filePath: string;
  private readonly redactionOptions: RedactionOptions;
  private readonly tokenCounter?: TokenCounter;
  private readonly header: CassetteHeader;
  private readonly exchanges: CassetteExchange[] = [];
  private seq = 0;

  constructor(options: {
    filePath: string;
    protocolProfile?: ProtocolProfile;
    transport?: TransportKind;
    redaction?: RedactionOptions;
    tokenCounter?: TokenCounter;
    metadata?: Record<string, unknown>;
  }) {
    this.filePath = options.filePath;
    this.redactionOptions = options.redaction ?? {};
    this.tokenCounter = options.tokenCounter;
    if (this.redactionOptions.allowUnredacted) {
      warnUnredactedEnabled();
    }
    const redactedInitMeta = redactCassetteMetadata(
      options.metadata,
      this.redactionOptions,
    );
    this.header = createCassetteHeader({
      protocolProfile: options.protocolProfile,
      transport: options.transport,
      allowUnredacted: this.redactionOptions.allowUnredacted,
      metadata: redactedInitMeta.value,
    });
    this.header.redactionCount += redactedInitMeta.redactions;
  }

  record(
    input: Omit<CassetteExchange, "type" | "id" | "seq" | "timestamp" | "estimatedTokens"> & {
      timestamp?: string;
      estimatedTokens?: number;
    },
  ): CassetteExchange {
    this.seq++;
    const rawExchange: CassetteExchange = {
      type: "exchange",
      id: `ex-${String(this.seq).padStart(4, "0")}`,
      seq: this.seq,
      timestamp: input.timestamp ?? new Date().toISOString(),
      transport: input.transport,
      protocolProfile: input.protocolProfile,
      direction: input.direction,
      ...(input.httpMethod !== undefined ? { httpMethod: input.httpMethod } : {}),
      ...(input.path !== undefined ? { path: input.path } : {}),
      ...(input.method !== undefined ? { method: input.method } : {}),
      ...(input.toolName !== undefined ? { toolName: input.toolName } : {}),
      ...(input.request !== undefined ? { request: input.request } : {}),
      ...(input.headers !== undefined ? { headers: input.headers } : {}),
      ...(input.responseHeaders !== undefined ? { responseHeaders: input.responseHeaders } : {}),
      ...(input.status !== undefined ? { status: input.status } : {}),
      ...(input.response !== undefined ? { response: input.response } : {}),
      ...(input.sseFrames !== undefined ? { sseFrames: input.sseFrames } : {}),
      estimatedTokens:
        input.estimatedTokens ?? estimateExchangeTokens(input, this.tokenCounter),
      latencyMs: input.latencyMs,
      ...(input.faultInjected !== undefined ? { faultInjected: input.faultInjected } : {}),
      ...(input.meta !== undefined ? { meta: input.meta } : {}),
    };

    // Always redact BEFORE pushing or flushing to disk
    const redacted = redactExchange(rawExchange, this.redactionOptions);
    this.header.redactionCount += redacted.redactions;
    // Re-estimate tokens after redaction so cassette estimates reflect stored payload
    redacted.value.estimatedTokens = estimateExchangeTokens(redacted.value, this.tokenCounter);
    this.exchanges.push(redacted.value);
    return redacted.value;
  }

  setMetadata(key: string, value: unknown): void {
    const res = redactCassetteMetadata({ [key]: value }, this.redactionOptions);
    if (!this.header.metadata) {
      this.header.metadata = {};
    }
    this.header.metadata[key] = res.value?.[key];
    this.header.redactionCount += res.redactions;
  }

  getCassette(): Cassette {
    return {
      header: structuredClone(this.header),
      exchanges: structuredClone(this.exchanges),
    };
  }

  flush(): Cassette {
    const lines = [
      JSON.stringify(this.header),
      ...this.exchanges.map((ex) => JSON.stringify(ex)),
    ];
    mkdirSync(dirname(this.filePath), { recursive: true });
    writeFileSync(this.filePath, `${lines.join("\n")}\n`, "utf8");
    return this.getCassette();
  }
}
